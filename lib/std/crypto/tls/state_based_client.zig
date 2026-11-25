//! Client TLS - TLS 1.2/1.3.
//! Zero heap allocation, zero IO, Zig 0.17.1.
//! Clear separation of concern between Handshake and Session enabling use-cases like kTLS
//! Restructures std.crypto.tls.Client - which runs a blocking
//! implementation - into a state machine.
//!
//! All IO, and memory ownership are delegated to the caller
//! while this module performs cryptographic computation,
//! making it participate optimally in blocking, non-blocking, and
//! multi-threaded IO implementations.
//!
//! Structs and functions that can be reproduced from tls.Client.zig verbatim
//! e.g KeyShare, CertificatePublicKey, logSecrets, and other helpers are reproduced verbatim
//!
//! Typical usage:
//!
//! // Initialize the Handshake
//! const hs = try Handshake.init(options);
//!
//! // Send the ClientHello that init() builds.
//! ring.send(id, fd, hs.readPendingOutput(), 0);
//!
//! // Drive the handshake until complete.
//! const n = @as(u32, @intCast(cqe.res);
//! switch (hs.feed(buf[0..n])) {
//!   .needs_more_data => // Get more data from the network,
//!   .has_output => Call hs.readPendingOutput() and send;
//!   .complete => |hs_complete| send fin_msg alongside HTTP VERB then swith to Session
//!   .err => |e| // Call hs.close(e),
//! }
//!
//! // Initialize Session
//! const session = Session.init(hs_complete.app_cipher,
//! hs.tls_version,
//! hs.read_seq,
//! hs.write_seq,
//! true ) // allow_truncation_attacks
//!
//! // Parse post_handshake_data first
//! // Drive Session until complete
//! switch (session.feed(buf[0..len], &plain)) {
//!   .text_len => |n| if (n > 0) // use decrypted data
//!   .key_update => |n| if (n > 0) // use decrypted data
//!     call session.acknowledgeKeyUpdate()
//!   .closed => |n| if (n > 0) // use decrypted data
//!     call session.close(Desctiption.close_notify, &close_buf)
//!   .err => |desc| // call session.close(desc, &err_buf)
//!
//! For Handshake, to know what alert the server sent, provide an `alert` buffer.
//! For Session, log the .err's Description

const std = @import("std");
const builtin = @import("builtin");
const Writer = std.Io.Writer;
const crypto = std.crypto;
const tls = crypto.tls;
const mem = std.mem;
const Certificate = crypto.Certificate;
const assert = std.debug.assert;
const max = std.math.maxInt;
const native_endian = builtin.cpu.arch.endian();
const hmacExpandLabel = tls.hmacExpandLabel;
const hkdfExpandLabel = tls.hkdfExpandLabel;
const tlsInt = tls.int;
const tlsArray = tls.array;
const Decoder = tls.Decoder;

/// Buffer needed for one full server flight
pub const min_buffer_len: u15 = tls.max_ciphertext_record_len;
// AES-GCM tag length is 16
// CHACHA20 tag length is 16
// AEGIS max tag length is 32
// This should be updated as tls.HandshakeCipher is updated to support new ciphers
const max_tag_length = 48;
const key_update_body_len = 6; // body + content_type
/// Buffer needed for a key rotation
pub const key_update_record_len = tls.record_header_len + key_update_body_len + max_tag_length; // 59 bytes
/// Buffer needed to send an alert
pub const alert_record_len = tls.record_header_len + max_tag_length + @sizeOf(tls.Alert) + @sizeOf(tls.ContentType);

// Worst case should be calculated
pub const min_enc_buf: u12 = max(u12); // 4095

/// Based on RFC 1035 maximum fully qualified domain name (FQDN) length
pub const recommended_host_buf_size: u8 = 254; // aligns with HostName.max_len

/// Options for certificate verification
pub const CaOptions = union(enum) {
    /// If you don't want the server certificates verified
    no_verification,
    /// If the server self signs their certificate with no backing certificate authority
    /// and that is okay for your use-case
    self_signed,
    /// Set this to certificate bundles currently existing on your os. You can use
    /// the `rescan` fn of `Bundle` to fetch them
    bundle: Certificate.Bundle,
};

pub const HostOptions = union(enum) {
    /// If you don't want the host verified, provide this option
    no_verification,
    /// If you need the hostname verified, set this to the host name
    /// e.g a string like 'ziglang.org', but preferrably a parsed uri.host
    explicit: []const u8,
};

pub const SslKeyLog = struct {
    client_key_seq: u64,
    server_key_seq: u64,
    client_random: [32]u8,
    writer: *Writer,

    fn clientCounter(key_log: *@This()) u64 {
        defer key_log.client_key_seq += 1;
        return key_log.client_key_seq;
    }

    fn serverCounter(key_log: *@This()) u64 {
        defer key_log.server_key_seq += 1;
        return key_log.server_key_seq;
    }
};

pub const Options = struct {
    host: HostOptions,
    ca: CaOptions,
    /// 240 cryptographically secure random bytes
    entropy: *const [240]u8,
    /// current time
    realtime_now_seconds: i64,
    ssl_key_log: ?*SslKeyLog = null,
    alert: ?*tls.Alert = null,
};

/// Returns the app cipher, post handshake data and finished message
///
/// `app_cipher` is used to setup session
///
/// `fin_msg` should be sent to the server to complete the `Handshake`
///
/// `post_hs_data` should be handed over to `Session` for decryption
pub const HandshakeComplete = struct {
    app_cipher: tls.ApplicationCipher,
    post_hs_data: []const u8,
    fin_msg: []const u8,
};

pub const HandshakeResult = union(enum) {
    /// Incomplete record in buffer. Make another recv request.
    needs_more_data,
    /// Encrypted bytes are ready. Call readPendingOutput()
    has_output,
    /// Handshake done. Submit the fin_msg and switch to Session
    complete: HandshakeComplete,
    /// Unrecoverable error. Notify the server by calling close()
    /// 10 times out of 11, if you get an internal error, you did not
    /// provide sufficient memory
    err: tls.Alert.Description,
};

pub const Handshake = struct {

    // States
    state: HandshakeState = .hello,
    cipher_state: CipherState = .cleartext,
    pending_cipher_state: CipherState = .cleartext,
    tls_version: tls.ProtocolVersion = undefined,

    // Crypto objects
    key_share: KeyShare,
    cipher: tls.HandshakeCipher = undefined,
    cert_pub_key: CertificatePublicKey = undefined,
    tls1_2_group: ?tls.NamedGroup = null,
    client_hello_rand: [32]u8,
    server_hello_rand: [32]u8 = undefined,
    legacy_session_id: [32]u8,
    cleartext_bufs: [2][tls.max_ciphertext_inner_record_len]u8 = undefined,

    // Certificate
    cert_index: u8 = 0,
    cert_buf_index: u1 = 0,
    prev_cert: Certificate.Parsed = undefined,
    ca: CaOptions,
    now_sec: i64,

    client_hello_end: u16 = 0,
    host_buf: [recommended_host_buf_size]u8 = undefined,
    host_len: u8 = 0,

    // Sequence counters
    read_seq: u24 = 0,
    write_seq: u24 = 0,

    /// Encrypted bytes received from the network accumulate here.
    in_buf: [min_buffer_len]u8 = undefined,
    in_len: u16 = 0,
    /// Encrypted bytes queued to be sent to the network.
    out_buf: [min_enc_buf]u8 = undefined,
    out_len: u16 = 0,
    /// Tracks sent output
    out_sent: u16 = 0,

    /// Provides facility for logging into systems like Wireshark or a file.
    ssl_key_log: ?*SslKeyLog = null,
    /// Populated when `error.TlsAlert` is encountered.
    alert: ?*tls.Alert = null,

    // This implementation has no notion of helloRetryRequest as does Zig's Client
    // There's also no notion of resumption using pre-shared keys (PSK), or cookies
    const HandshakeState = enum {
        /// In this state we expect only a server hello message.
        hello,
        /// In this state we expect only an encrypted_extensions message.
        encrypted_extensions,
        /// In this state we expect certificate handshake messages.
        certificate,
        /// In this state we expect certificate or certificate_verify messages.
        /// certificate messages are ignored since the trust chain is already
        /// established.
        trust_chain_established,
        /// In this state, we expect only the server_hello_done handshake message.
        server_hello_done,
        /// In this state, we expect only the finished handshake message.
        finished,
    };

    const CipherState = enum {
        /// No cipher is in use
        cleartext,
        /// Handshake cipher is in use
        handshake,
        /// Application cipher is in use
        application,
    };

    /// Build the ClientHello and return a ready Handshake.
    /// After `init()`, call `readPendingOutput()` and send those bytes before
    /// calling `feed()`.
    pub fn init(options: Options) error{ HostNameTooLong, InsufficientEntropy, InternalError }!Handshake {
        const host: []const u8 = switch (options.host) {
            .no_verification => "",
            .explicit => |host| host,
        };
        const host_len: u8 = @intCast(host.len);
        if (host.len > recommended_host_buf_size) return error.HostNameTooLong;

        const client_hello_rand = options.entropy[0..32].*;
        const legacy_session_id = options.entropy[32..64].*;

        var key_share = KeyShare.init(options.entropy[64..240]) catch
            return error.InsufficientEntropy;

        const extensions_payload =
            tls.extension(.supported_versions, tlsArray(u8, tls.ProtocolVersion, .{
                .tls_1_3,
                .tls_1_2,
            })) ++
            tls.extension(.signature_algorithms, tlsArray(u16, tls.SignatureScheme, .{
                .ecdsa_secp256r1_sha256,
                .ecdsa_secp384r1_sha384,
                .rsa_pkcs1_sha256,
                .rsa_pkcs1_sha384,
                .rsa_pkcs1_sha512,
                .rsa_pss_rsae_sha256,
                .rsa_pss_rsae_sha384,
                .rsa_pss_rsae_sha512,
                .rsa_pss_pss_sha256,
                .rsa_pss_pss_sha384,
                .rsa_pss_pss_sha512,
                .rsa_pkcs1_sha1,
                .ed25519,
            })) ++
            tls.extension(.supported_groups, tlsArray(u16, tls.NamedGroup, .{
                .x25519_ml_kem768, .secp256r1, .secp384r1, .x25519,
            })) ++
            tls.extension(.psk_key_exchange_modes, tlsArray(u8, tls.PskKeyExchangeMode, .{
                .psk_dhe_ke,
            })) ++
            tls.extension(.key_share, tlsArray(
                u16,
                u8,
                tlsInt(u16, @backingInt(tls.NamedGroup.x25519_ml_kem768)) ++
                    tlsArray(u16, u8, key_share.ml_kem768_kp.public_key.toBytes() ++ key_share.x25519_kp.public_key) ++
                    tlsInt(u16, @backingInt(tls.NamedGroup.secp256r1)) ++
                    tlsArray(u16, u8, key_share.secp256r1_kp.public_key.toUncompressedSec1()) ++
                    tlsInt(u16, @backingInt(tls.NamedGroup.secp384r1)) ++
                    tlsArray(u16, u8, key_share.secp384r1_kp.public_key.toUncompressedSec1()) ++
                    tlsInt(u16, @backingInt(tls.NamedGroup.x25519)) ++
                    tlsArray(u16, u8, key_share.x25519_kp.public_key),
            ));

        const server_name_extension = tlsInt(u16, @backingInt(tls.ExtensionType.server_name)) ++
            tlsInt(u16, 2 + 1 + 2 + host_len) ++
            tlsInt(u16, 1 + 2 + host_len) ++
            [1]u8{0x00} ++
            tlsInt(u16, host_len);
        const server_name_extension_len = switch (options.host) {
            .no_verification => 0,
            .explicit => server_name_extension.len + host_len,
        };
        const extensions_header =
            tlsInt(u16, @intCast(extensions_payload.len + server_name_extension_len)) ++
            extensions_payload ++
            server_name_extension;

        const hello_body =
            tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
            client_hello_rand ++
            [1]u8{32} ++ legacy_session_id ++
            cipher_suites ++
            tlsArray(u8, tls.CompressionMethod, .{.null}) ++
            extensions_header;

        const body_header =
            [1]u8{@backingInt(tls.HandshakeType.client_hello)} ++
            tlsInt(u24, @intCast(hello_body.len - server_name_extension.len + server_name_extension_len)) ++
            hello_body;

        const client_hello_buf =
            [1]u8{@backingInt(tls.ContentType.handshake)} ++
            tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_0)) ++
            tlsInt(u16, @intCast(body_header.len - server_name_extension.len + server_name_extension_len)) ++
            body_header;

        const client_hello = switch (options.host) {
            .no_verification => client_hello_buf[0 .. client_hello_buf.len - server_name_extension.len],
            .explicit => &client_hello_buf,
        };

        var hs = Handshake{
            .key_share = key_share,
            .client_hello_rand = client_hello_rand,
            .legacy_session_id = legacy_session_id,
            .ca = options.ca,
            .now_sec = options.realtime_now_seconds,
            .ssl_key_log = options.ssl_key_log,
            .alert = options.alert,
        };

        // Populate host and client_hello into out buffer.
        assert(host.len <= hs.host_buf.len);
        @memcpy(hs.host_buf[0..host.len], host);
        hs.host_len = @intCast(host.len);

        if (client_hello.len + host.len > hs.out_buf.len) return error.InternalError;
        @memcpy(hs.out_buf[0..client_hello.len], client_hello);
        hs.out_len = @intCast(client_hello.len);
        if (host.len > 0) {
            @memcpy(hs.out_buf[hs.out_len..][0..host.len], host);
            hs.out_len += @intCast(host.len);
        }

        // Hold client_hello for later hashing
        const body = hs.out_buf[tls.record_header_len..hs.out_len];

        if (body.len > hs.cleartext_bufs[0].len) return error.InternalError;
        @memcpy(hs.cleartext_bufs[0][0..body.len], body);
        hs.client_hello_end = @intCast(body.len);

        return hs;
    }

    /// Returns all bytes that should be sent to the server.
    pub fn readPendingOutput(hs: *Handshake) []const u8 {
        const ready_len = hs.out_len - hs.out_sent;
        const output = hs.out_buf[hs.out_sent..hs.out_len];

        assert(output.len == ready_len);

        hs.out_len = 0;
        hs.out_sent = 0;
        return output;
    }

    fn appendOutput(hs: *Handshake, bytes: []const u8) void {
        assert(hs.out_buf.len >= hs.out_len + bytes.len);
        @memcpy(hs.out_buf[hs.out_len..][0..bytes.len], bytes);
        hs.out_len += @intCast(bytes.len);
    }

    /// Notify the server on error.
    ///
    /// This resolves issue #14167: https://github.com/ziglang/zig/issues/14167
    pub fn close(hs: *Handshake, description: tls.Alert.Description) []const u8 {
        // Justification for always sending a fatal alert:
        // 1.2: https://datatracker.ietf.org/doc/html/rfc5246#section-7.2:~:text=If%20the%0A%20%20%20implementation%20chooses%20to%20send%20an%20alert%20but%20intends%20to%20close%20the%0A%20%20%20connection%20immediately%20afterwards%2C%20it%20MUST%20send%20that%20alert%20at%20the%0A%20%20%20fatal%20alert%20level.
        // 1.3: https://datatracker.ietf.org/doc/html/rfc9846#section-6.2:~:text=All%20the%20alerts%20listed%20in%20Section%206.2%20MUST%20be%20sent%20with%20AlertLevel%3Dfatal%20and%20MUST%20be%20treated%20as%20error%20alerts%20when%20received%20regardless%20of%20the%20AlertLevel%20in%20the%20message.%20Unknown%20Alert%20types%20MUST%20be%20treated%20as%20error%20alerts.

        if (hs.out_len > hs.out_sent) _ = hs.readPendingOutput(); // Drain any existing data
        const alert = [_]u8{
            @backingInt(tls.Alert.Level.fatal),
            @backingInt(description),
        };
        assert(hs.out_buf.len >= tls.record_header_len + 2);
        assert(hs.out_len == 0);

        switch (hs.cipher_state) {
            .cleartext => {
                const header = [1]u8{@backingInt(tls.ContentType.alert)} ++
                    tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                    tlsInt(u16, 2);
                hs.appendOutput(&header);
                hs.appendOutput(&alert);
            },
            .handshake => switch (hs.cipher) {
                inline else => |*p| {
                    assert(hs.tls_version == .tls_1_3);
                    const P = @TypeOf(p.*).A;
                    const pv = &p.version.tls_1_3;

                    var inner_ct_buf: [alert.len + 1]u8 = undefined;
                    @memcpy(inner_ct_buf[0..alert.len], &alert);
                    inner_ct_buf[alert.len] = @backingInt(tls.ContentType.alert);

                    const result = encrypt_1_3(
                        P.AEAD,
                        pv.client_handshake_key,
                        pv.client_handshake_iv,
                        &hs.write_seq,
                        inner_ct_buf[0 .. alert.len + 1],
                        hs.out_buf[hs.out_len..],
                    );
                    hs.out_len += result.len;
                },
            },
            .application => switch (hs.cipher) {
                inline else => |*p| {
                    assert(hs.tls_version == .tls_1_2);
                    const P = @TypeOf(p.*).A;
                    const n = encrypt_1_2(
                        P,
                        p.version.tls_1_2.app_cipher,
                        .alert,
                        &hs.write_seq,
                        &alert,
                        hs.out_buf[hs.out_len..],
                    ) catch unreachable; // write_seq cannot hit maxInt(u24) during handshake
                    hs.out_len += n;
                },
            },
        }
        return hs.readPendingOutput();
    }

    /// Receives encrypted bytes from the network.
    /// Returns what the caller should do next.
    pub fn feed(hs: *Handshake, data: []const u8) HandshakeResult {
        if (hs.in_len + data.len > hs.in_buf.len) return .{ .err = .internal_error };

        @memcpy(hs.in_buf[hs.in_len..][0..data.len], data);
        hs.in_len += @intCast(data.len);

        // Process as many complete records as are buffered.
        while (hs.in_len >= tls.record_header_len) {
            const record_len = mem.readInt(u16, hs.in_buf[3..5], .big);
            if (record_len > tls.max_ciphertext_len) return .{ .err = .record_overflow };

            const record_total = tls.record_header_len + record_len;
            if (hs.in_len < record_total) break;

            // We have a complete record at in_buf[0..record_total].
            const result = hs.processRecord(hs.in_buf[0..record_total]);

            const remaining = hs.in_len - record_total;
            // Shift the buffer to process any more data left in hs.in_buf.
            @memmove(hs.in_buf[0..remaining], hs.in_buf[record_total..hs.in_len]);
            hs.in_len = remaining;

            switch (result) {
                .needs_more_data, .has_output => {},

                .complete => |c| return .{ .complete = .{
                    .app_cipher = c.app_cipher,
                    .post_hs_data = hs.in_buf[0..hs.in_len],
                    .fin_msg = hs.readPendingOutput(),
                } },

                .err => |e| return .{ .err = e },
            }
        }
        return if (hs.out_len > hs.out_sent) .has_output else .needs_more_data;
    }

    fn getHost(hs: *const Handshake) []const u8 {
        return hs.host_buf[0..hs.host_len];
    }

    /// Process one complete TLS record. Returns a HandshakeResult.
    fn processRecord(hs: *Handshake, record: []const u8) HandshakeResult {
        if (record.len < tls.record_header_len) return .{ .err = .unexpected_message };
        if (record.len > tls.max_ciphertext_record_len) return .{ .err = .record_overflow };

        const record_content_type: tls.ContentType = @fromBackingInt(@intCast(record[0]));
        const record_body_len = mem.readInt(u16, record[3..5], .big);
        const record_body = record[tls.record_header_len..][0..record_body_len];

        // A content_type_decoder, decodes messages from network hexes
        // e.g "16 03 03 00 40" to data the application can use
        var content_type_decoder: Decoder = undefined;
        var content_type: tls.ContentType = undefined;

        switch (hs.cipher_state) {
            .cleartext => {
                content_type_decoder = Decoder.fromTheirSlice(@constCast(record_body));
                content_type = record_content_type;
            },
            .handshake => {
                // TLS 1.3 encrypted handshake record.
                if (record_content_type != .application_data) return .{ .err = .unexpected_message };

                const res = hs.decrypt_1_3(
                    record[0..tls.record_header_len],
                    record_body,
                    &hs.cleartext_bufs[hs.cert_buf_index],
                ) catch |e| switch (e) {
                    error.TlsRecordOverflow => return .{ .err = .record_overflow },
                    error.TlsBadRecordMac => return .{ .err = .bad_record_mac },
                    error.TlsDecodeError => return .{ .err = .decode_error },
                };
                content_type = res.ct;
                content_type_decoder = res.decoder;
            },
            .application => {
                // TLS 1.2 encrypted handshake record.
                if (record_content_type != .handshake) return .{ .err = .unexpected_message };
                content_type = .handshake;
                content_type_decoder = hs.decrypt_1_2(
                    record[0..tls.record_header_len],
                    record_body,
                    &hs.cleartext_bufs[hs.cert_buf_index],
                ) catch |e| switch (e) {
                    error.TlsRecordOverflow => return .{ .err = .record_overflow },
                    error.TlsBadRecordMac => return .{ .err = .bad_record_mac },
                };
            },
        }

        switch (content_type) {
            .alert => {
                content_type_decoder.ensure(2) catch return .needs_more_data;
                if (hs.alert) |a| a.* = .{
                    .level = content_type_decoder.decode(tls.Alert.Level),
                    .description = content_type_decoder.decode(tls.Alert.Description),
                };
                return .{ .err = .close_notify }; // No matter what the alert is (including user_canceled), Close the connection.
            },
            .change_cipher_spec => {
                content_type_decoder.ensure(1) catch return .needs_more_data;
                if (content_type_decoder.decode(tls.ChangeCipherSpecType) != .change_cipher_spec)
                    return .{ .err = .unexpected_message };
                hs.cipher_state = hs.pending_cipher_state;
                return .needs_more_data;
            },
            .handshake => {
                return hs.processHandshakeMessages(&content_type_decoder);
            },
            else => return .{ .err = .unexpected_message },
        }
    }

    const DecryptResult = struct { ct: tls.ContentType, decoder: Decoder };
    const DecryptError = error{ TlsRecordOverflow, TlsBadRecordMac, TlsDecodeError };
    fn decrypt_1_3(
        hs: *Handshake,
        record_header: []const u8,
        record_body: []const u8,
        out: []u8,
    ) DecryptError!DecryptResult {
        switch (hs.cipher) {
            inline else => |*p| { // Renaming p - cipher_suite and P - application_cipher_type could improve clarity
                const pv = &p.version.tls_1_3;
                const P = @TypeOf(p.*).A;
                if (record_body.len < P.AEAD.tag_length) return error.TlsRecordOverflow;
                const ciphertext_len = record_body.len - P.AEAD.tag_length;
                const ciphertext = record_body[0..ciphertext_len];
                const auth_tag = record_body[ciphertext_len..][0..P.AEAD.tag_length].*;

                if (ciphertext_len > out.len) return error.TlsRecordOverflow;
                const cleartext = out[0..ciphertext_len];
                const nonce = nonce: {
                    const V = @Vector(P.AEAD.nonce_length, u8);
                    const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                    const operand: V = pad ++ @as([8]u8, @bitCast(big(@as(u64, hs.read_seq))));
                    break :nonce @as(V, pv.server_handshake_iv) ^ operand;
                };
                P.AEAD.decrypt(cleartext, ciphertext, auth_tag, record_header, nonce, pv.server_handshake_key) catch return error.TlsBadRecordMac;

                hs.read_seq += 1;

                const n = mem.trimEnd(u8, cleartext, "\x00").len;
                if (n == 0) return error.TlsDecodeError;
                const ct: tls.ContentType = @fromBackingInt(@intCast(cleartext[n - 1]));
                const decoder = Decoder.fromTheirSlice(@constCast(cleartext[0 .. n - 1]));
                return .{ .ct = ct, .decoder = decoder };
            },
        }
    }

    // TLS 1.2 application-cipher decryption (used for Finished)
    fn decrypt_1_2(
        hs: *Handshake,
        record_header: []const u8,
        record_body: []const u8,
        out: []u8,
    ) error{ TlsRecordOverflow, TlsBadRecordMac }!Decoder {
        switch (hs.cipher) {
            inline else => |*p| {
                const pv = &p.version.tls_1_2;
                const P = @TypeOf(p.*).A;
                if (record_body.len < P.record_iv_length + P.mac_length) return error.TlsRecordOverflow;
                const msg_len: u16 = @intCast(record_body.len - P.record_iv_length - P.mac_length);
                if (msg_len > out.len) return error.TlsRecordOverflow;
                const cleartext = out[0..msg_len];
                const ad = mem.toBytes(big(@as(u64, hs.read_seq))) ++
                    record_header[0 .. 1 + 2] ++
                    mem.toBytes(big(msg_len));
                const record_iv = record_body[0..P.record_iv_length].*;
                const masked_read_seq = hs.read_seq & comptime std.math.shl(u24, std.math.maxInt(u24), 8 * P.record_iv_length);
                const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                    const V = @Vector(P.AEAD.nonce_length, u8);
                    const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                    const operand: V = pad ++ @as([8]u8, @bitCast(big(@as(u64, masked_read_seq))));
                    break :nonce @as(V, pv.app_cipher.server_write_IV ++ record_iv) ^ operand;
                };
                const ciphertext = record_body[P.record_iv_length..][0..msg_len];
                const auth_tag = record_body[P.record_iv_length + msg_len ..][0..P.mac_length].*;
                P.AEAD.decrypt(cleartext, ciphertext, auth_tag, ad, nonce, pv.app_cipher.server_write_key) catch return error.TlsBadRecordMac;
                hs.read_seq += 1;
                return Decoder.fromTheirSlice(@constCast(cleartext));
            },
        }
    }

    /// Loops over all the different message types in a record and calls `processHandshake` to handle them
    fn processHandshakeMessages(
        hs: *Handshake,
        ctd: *Decoder, // At this point, the decoder has the decrypted handshake body. The record_header is stripped
        // For TLS 1.2 This is `HandshakeType.finished` which contains handshake_header and verify_data per https://tls12.xargs.org/#server-handshake-finished
        // For TLS 1.3 This could be either encrypted_extensions, certificate, certificate_verify, or finished.
    ) HandshakeResult {
        while (!ctd.eof()) {
            ctd.ensure(4) catch return .needs_more_data;
            const handshake_type = ctd.decode(tls.HandshakeType);
            const handshake_len = ctd.decode(u24);
            var hsd = ctd.sub(handshake_len) catch return .needs_more_data;
            const wrapped = ctd.buf[ctd.idx - handshake_len - 4 .. ctd.idx];

            const result = hs.processHandshakeMessage(handshake_type, &hsd, wrapped);
            switch (result) {
                .needs_more_data => {},
                else => return result,
            }
        }

        if (hs.out_len > hs.out_sent) return .has_output;
        return .needs_more_data;
    }

    fn processHandshakeMessage(
        hs: *Handshake,
        handshake_type: tls.HandshakeType,
        handshake_decoder: *Decoder, // At this point, the type and len has been stripped.
        wrapped: []const u8, // The decrypted handshake data with its type and len intact
    ) HandshakeResult {
        var key_seq: u8 = 0;
        switch (handshake_type) {
            .server_hello => {
                if (hs.cipher_state != .cleartext) return .{ .err = .unexpected_message };
                if (hs.state != .hello) return .{ .err = .unexpected_message };

                handshake_decoder.ensure(2 + 32 + 1) catch return .{ .err = .decode_error };
                const legacy_version: tls.ProtocolVersion = @fromBackingInt(@intCast(handshake_decoder.decode(u16)));
                if (legacy_version != .tls_1_2) return .{ .err = .protocol_version };
                @memcpy(&hs.server_hello_rand, handshake_decoder.array(32));

                if (mem.eql(u8, &hs.server_hello_rand, &tls.hello_retry_request_sequence)) {
                    // This client implementation does not expect a "HelloRetryRequest". Same as Zig's Client.
                    return .{ .err = .unexpected_message };
                }
                const legacy_session_id_echo_len = handshake_decoder.decode(u8);

                handshake_decoder.ensure(legacy_session_id_echo_len + 2 + 1) catch return .{ .err = .decode_error };
                const legacy_session_id_echo = handshake_decoder.slice(legacy_session_id_echo_len);
                const cipher_suite_tag = handshake_decoder.decode(tls.CipherSuite);
                handshake_decoder.skip(1); // legacy compression method
                var supported_version: ?tls.ProtocolVersion = null;

                if (!handshake_decoder.eof()) {
                    handshake_decoder.ensure(2) catch return .{ .err = .decode_error };
                    const extensions_size = handshake_decoder.decode(u16);
                    var all_extension_decoder = handshake_decoder.sub(extensions_size) catch return .{ .err = .decode_error };
                    while (!all_extension_decoder.eof()) {
                        all_extension_decoder.ensure(2 + 2) catch return .{ .err = .decode_error };
                        const extension_type = all_extension_decoder.decode(tls.ExtensionType);
                        const ext_size = all_extension_decoder.decode(u16);
                        var extension_decoder = all_extension_decoder.sub(ext_size) catch return .{ .err = .decode_error };
                        switch (extension_type) {
                            .supported_versions => {
                                extension_decoder.ensure(2) catch return .{ .err = .decode_error };
                                supported_version = @fromBackingInt(@intCast(extension_decoder.decode(u16)));
                                if (supported_version != .tls_1_3) return .{ .err = .illegal_parameter };
                            },
                            .key_share => {
                                if (hs.key_share.getSharedSecret()) |_| return .{ .err = .illegal_parameter };
                                extension_decoder.ensure(4) catch return .{ .err = .decode_error };
                                const named_group = extension_decoder.decode(tls.NamedGroup);
                                const key_size = extension_decoder.decode(u16);
                                extension_decoder.ensure(key_size) catch return .{ .err = .decode_error };
                                hs.key_share.exchange(named_group, extension_decoder.slice(key_size)) catch |e| switch (e) {
                                    error.TlsIllegalParameter => return .{ .err = .illegal_parameter },
                                    error.TlsDecryptFailure => return .{ .err = .decrypt_error },
                                };
                            },
                            else => {},
                        }
                    }
                }

                hs.tls_version = supported_version orelse legacy_version;
                switch (hs.tls_version) {
                    .tls_1_3 => if (!mem.eql(u8, legacy_session_id_echo, &hs.legacy_session_id)) return .{ .err = .illegal_parameter },
                    .tls_1_2 => if (mem.eql(u8, hs.server_hello_rand[24..31], "DOWNGRD") and
                        hs.server_hello_rand[31] >> 1 == 0x00) // Downgrade Attack
                        return .{ .err = .illegal_parameter },
                    else => return .{ .err = .illegal_parameter },
                }

                // We establish the cipher_suite's hashing
                switch (cipher_suite_tag) {
                    inline .AES_128_GCM_SHA256,
                    .AES_256_GCM_SHA384,
                    .CHACHA20_POLY1305_SHA256,
                    .AEGIS_256_SHA512,
                    .AEGIS_128L_SHA256,

                    .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                    .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                    .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                    => |tag| {
                        hs.cipher = @unionInit(tls.HandshakeCipher, @tagName(tag.with()), .{
                            .transcript_hash = .init(.{}),
                            .version = undefined,
                        });
                        const p = &@field(hs.cipher, @tagName(tag.with()));
                        p.transcript_hash.update(hs.cleartext_bufs[0][0..hs.client_hello_end]);
                        p.transcript_hash.update(wrapped);
                    },
                    else => return .{ .err = .illegal_parameter },
                }

                switch (hs.tls_version) {
                    .tls_1_3 => {
                        // Derive handshake keys.
                        switch (cipher_suite_tag) {
                            inline .AES_128_GCM_SHA256,
                            .AES_256_GCM_SHA384,
                            .CHACHA20_POLY1305_SHA256,
                            .AEGIS_256_SHA512,
                            .AEGIS_128L_SHA256,
                            => |tag| {
                                const shared_key = hs.key_share.getSharedSecret() orelse return .{ .err = .illegal_parameter };
                                const p = &@field(hs.cipher, @tagName(tag.with()));
                                const P = @TypeOf(p.*).A;
                                const hello_hash = p.transcript_hash.peek();
                                const zeroes: [P.Hash.digest_length]u8 = @splat(0);
                                const early_secret = P.Hkdf.extract(&[1]u8{0}, &zeroes);
                                const empty_hash = tls.emptyHash(P.Hash);
                                p.version = .{ .tls_1_3 = undefined };
                                const pv = &p.version.tls_1_3;
                                const hs_derived_secret = hkdfExpandLabel(P.Hkdf, early_secret, "derived", &empty_hash, P.Hash.digest_length);
                                pv.handshake_secret = P.Hkdf.extract(&hs_derived_secret, shared_key);
                                const ap_derived_secret = hkdfExpandLabel(P.Hkdf, pv.handshake_secret, "derived", &empty_hash, P.Hash.digest_length);
                                pv.master_secret = P.Hkdf.extract(&ap_derived_secret, &zeroes);
                                const client_secret = hkdfExpandLabel(P.Hkdf, pv.handshake_secret, "c hs traffic", &hello_hash, P.Hash.digest_length);
                                const server_secret = hkdfExpandLabel(P.Hkdf, pv.handshake_secret, "s hs traffic", &hello_hash, P.Hash.digest_length);
                                if (hs.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
                                    .client_random = &hs.client_hello_rand,
                                }, .{
                                    .SERVER_HANDSHAKE_TRAFFIC_SECRET = &server_secret,
                                    .CLIENT_HANDSHAKE_TRAFFIC_SECRET = &client_secret,
                                });
                                pv.client_finished_key = hkdfExpandLabel(P.Hkdf, client_secret, "finished", "", P.Hmac.key_length);
                                pv.server_finished_key = hkdfExpandLabel(P.Hkdf, server_secret, "finished", "", P.Hmac.key_length);
                                pv.client_handshake_key = hkdfExpandLabel(P.Hkdf, client_secret, "key", "", P.AEAD.key_length);
                                pv.server_handshake_key = hkdfExpandLabel(P.Hkdf, server_secret, "key", "", P.AEAD.key_length);
                                pv.client_handshake_iv = hkdfExpandLabel(P.Hkdf, client_secret, "iv", "", P.AEAD.nonce_length);
                                pv.server_handshake_iv = hkdfExpandLabel(P.Hkdf, server_secret, "iv", "", P.AEAD.nonce_length);
                            },
                            else => return .{ .err = .illegal_parameter },
                        }
                        hs.pending_cipher_state = .handshake;
                        hs.state = .encrypted_extensions;
                    },
                    .tls_1_2 => switch (cipher_suite_tag) {
                        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                        => hs.state = .certificate,
                        else => return .{ .err = .illegal_parameter },
                    },
                    else => return .{ .err = .illegal_parameter },
                }
                return .needs_more_data;
            },

            // This implementation like Zig's Client does nothing with extensions for now.
            .encrypted_extensions => {
                if (hs.tls_version != .tls_1_3) return .{ .err = .unexpected_message };
                if (hs.cipher_state != .handshake) return .{ .err = .unexpected_message };
                if (hs.state != .encrypted_extensions) return .{ .err = .unexpected_message };

                switch (hs.cipher) {
                    inline else => |*p| p.transcript_hash.update(wrapped),
                }

                handshake_decoder.ensure(2) catch return .{ .err = .decode_error };
                const total_ext_size = handshake_decoder.decode(u16);
                var all_extension_decoder = handshake_decoder.sub(total_ext_size) catch return .{ .err = .decode_error };
                while (!all_extension_decoder.eof()) {
                    all_extension_decoder.ensure(4) catch return .{ .err = .decode_error };
                    const extension_type = all_extension_decoder.decode(tls.ExtensionType);
                    const ext_size = all_extension_decoder.decode(u16);
                    _ = all_extension_decoder.sub(ext_size) catch return .{ .err = .decode_error };
                    switch (extension_type) {
                        .server_name => {},
                        else => {},
                    }
                }

                hs.state = .certificate;
                return .needs_more_data;
            },

            .certificate => cert: {
                if (hs.cipher_state == .application) return .{ .err = .unexpected_message };
                switch (hs.state) {
                    .certificate => {},
                    .trust_chain_established => break :cert,
                    else => return .{ .err = .unexpected_message },
                }
                switch (hs.cipher) {
                    inline else => |*p| p.transcript_hash.update(wrapped),
                }
                switch (hs.tls_version) {
                    .tls_1_3 => {
                        handshake_decoder.ensure(1 + 3) catch return .{ .err = .decode_error };
                        const cert_req_ctx_len = handshake_decoder.decode(u8);
                        if (cert_req_ctx_len != 0) return .{ .err = .illegal_parameter };
                    },
                    .tls_1_2 => handshake_decoder.ensure(3) catch return .{ .err = .decode_error },
                    else => unreachable,
                }
                const certs_size = handshake_decoder.decode(u24);
                var certs_decoder = handshake_decoder.sub(certs_size) catch return .{ .err = .decode_error };
                while (!certs_decoder.eof()) {
                    certs_decoder.ensure(3) catch return .{ .err = .decode_error };
                    const cert_size = certs_decoder.decode(u24);
                    const certd = certs_decoder.sub(cert_size) catch return .{ .err = .decode_error };

                    if (hs.tls_version == .tls_1_3) {
                        certs_decoder.ensure(2) catch return .{ .err = .decode_error };
                        const total_ext_size = certs_decoder.decode(u16);
                        const all_extd = certs_decoder.sub(total_ext_size) catch return .{ .err = .decode_error };
                        _ = all_extd; // Certificate extensions are not used in this implementation, same as Zig Client.
                    }

                    const subject_cert: Certificate = .{
                        .buffer = certd.buf,
                        .index = @intCast(certd.idx),
                    };

                    const subject = subject_cert.parse() catch return .{ .err = .bad_certificate };
                    if (hs.cert_index == 0) {
                        switch (hs.host_len > 0) {
                            true => subject.verifyHostName(hs.getHost()) catch return .{ .err = .unrecognized_name },
                            false => {},
                        }
                        hs.cert_pub_key.init(subject.pub_key_algo, subject.pubKey()) catch return .{ .err = .bad_certificate };
                    } else {
                        hs.prev_cert.verify(subject, hs.now_sec) catch |e| switch (e) {
                            error.CertificateNotYetValid,
                            error.CertificateExpired,
                            => return .{ .err = .certificate_expired },

                            error.CertificateSignatureAlgorithmUnsupported,
                            error.CertificateSignatureNamedCurveUnsupported,
                            error.CertificateSignatureUnsupportedBitCount,
                            => return .{ .err = .unsupported_certificate },

                            else => return .{ .err = .bad_certificate },
                        };
                    }
                    switch (hs.ca) {
                        .no_verification => {
                            hs.state = .trust_chain_established;
                            break :cert;
                        },
                        .self_signed => {
                            subject.verify(subject, hs.now_sec) catch |e| switch (e) {
                                error.CertificateNotYetValid,
                                error.CertificateExpired,
                                => return .{ .err = .certificate_expired },

                                error.CertificateSignatureAlgorithmUnsupported,
                                error.CertificateSignatureNamedCurveUnsupported,
                                error.CertificateSignatureUnsupportedBitCount,
                                => return .{ .err = .unsupported_certificate },

                                else => return .{ .err = .bad_certificate },
                            };
                            hs.state = .trust_chain_established;
                            break :cert;
                        },
                        .bundle => |ca_bundle| if (ca_bundle.verify(subject, hs.now_sec)) |_| {
                            hs.state = .trust_chain_established;
                            break :cert;
                        } else |e| switch (e) {
                            error.CertificateIssuerNotFound => {},
                            error.CertificateNotYetValid,
                            error.CertificateExpired,
                            => return .{ .err = .certificate_expired },

                            error.CertificateSignatureAlgorithmUnsupported,
                            error.CertificateSignatureNamedCurveUnsupported,
                            error.CertificateSignatureUnsupportedBitCount,
                            => return .{ .err = .unsupported_certificate },

                            else => return .{ .err = .bad_certificate },
                        },
                    }
                    hs.prev_cert = subject;
                    hs.cert_index += 1;
                }
                hs.cert_buf_index +%= 1; // This is carried over as a legacy of Zig's Client.
                // But the spec advises that cert records come in one response from the server (alongside other records)
                // And in this implementation we run through all certs using the while (!certs_decoder.eof()) loop
                // This means we do not really use cleartext_buf[1] and we can simplify the implementation by having 1
                // cleartext_buf and no cert_buf_index. This is useful though when certs arrive in 2 separate responses.
                // Note that RFC8446 in Appendix C3 also advises that Certificate may be large enough to require fragmentation
                // To settle this, it should be tested with real-world scenarios.
                return .needs_more_data;
            },

            // ServerKeyExchange (TLS 1.2)
            .server_key_exchange => {
                if (hs.tls_version != .tls_1_2) return .{ .err = .unexpected_message };
                if (hs.cipher_state != .cleartext) return .{ .err = .unexpected_message };
                switch (hs.state) {
                    .trust_chain_established => {},
                    .certificate => return .{ .err = .handshake_failure },
                    else => return .{ .err = .unexpected_message },
                }
                switch (hs.cipher) {
                    inline else => |*p| p.transcript_hash.update(wrapped),
                }
                handshake_decoder.ensure(1 + 2 + 1) catch return .{ .err = .decode_error };
                const curve_type = handshake_decoder.decode(u8);
                if (curve_type != 0x03) return .{ .err = .illegal_parameter };
                const named_group = handshake_decoder.decode(tls.NamedGroup);
                hs.tls1_2_group = named_group;
                const key_size = handshake_decoder.decode(u8);
                handshake_decoder.ensure(key_size) catch return .{ .err = .decode_error };
                const server_pub_key = handshake_decoder.slice(key_size);
                hs.cert_pub_key.verifySignature(handshake_decoder, &.{
                    &hs.client_hello_rand,
                    &hs.server_hello_rand,
                    handshake_decoder.buf[0..handshake_decoder.idx],
                }) catch return .{ .err = .decrypt_error };
                hs.key_share.exchange(named_group, server_pub_key) catch
                    return .{ .err = .decrypt_error };
                hs.state = .server_hello_done;
                return .needs_more_data;
            },

            // ServerHelloDone (TLS 1.2)
            .server_hello_done => {
                if (hs.tls_version != .tls_1_2) return .{ .err = .unexpected_message };
                if (hs.cipher_state != .cleartext) return .{ .err = .unexpected_message };
                if (hs.state != .server_hello_done) return .{ .err = .unexpected_message };

                // We generate the public key
                const public_key_bytes: []const u8 = switch (hs.tls1_2_group orelse .secp256r1) {
                    .secp256r1 => &hs.key_share.secp256r1_kp.public_key.toUncompressedSec1(),
                    .secp384r1 => &hs.key_share.secp384r1_kp.public_key.toUncompressedSec1(),
                    .x25519 => &hs.key_share.x25519_kp.public_key,
                    else => return .{ .err = .illegal_parameter },
                };

                // Generate the public key wrapper
                const client_key_exchange_prefix =
                    [1]u8{@backingInt(tls.ContentType.handshake)} ++
                    tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                    tlsInt(u16, @intCast(public_key_bytes.len + 5)) ++
                    [1]u8{@backingInt(tls.HandshakeType.client_key_exchange)} ++
                    tlsInt(u24, @intCast(public_key_bytes.len + 1)) ++
                    [1]u8{@as(u8, @intCast(public_key_bytes.len))};

                // Assemble the change_cipher_spec msg
                const client_change_cipher_spec_msg =
                    [1]u8{@backingInt(tls.ContentType.change_cipher_spec)} ++
                    tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                    tlsArray(u16, tls.ChangeCipherSpecType, .{.change_cipher_spec});

                // Get pre-master secret
                const pre_master_secret = hs.key_share.getSharedSecret().?;

                // Based on the cipher_suite,
                // We generate the master secret
                // Build a key block
                // Build a client finished message
                // Simulate what the server finished will be and save it
                // Build a nonce and a client verify msg
                // Encrypt the client verify msg
                // Send it all out to be delivered to the server
                // All the while updating the transcript hash
                switch (hs.cipher) {
                    inline else => |*p| {
                        const P = @TypeOf(p.*).A;
                        p.transcript_hash.update(wrapped);
                        p.transcript_hash.update(client_key_exchange_prefix[tls.record_header_len..]);
                        p.transcript_hash.update(public_key_bytes);

                        const master_secret = hmacExpandLabel(P.Hmac, pre_master_secret, &.{
                            "master secret", &hs.client_hello_rand, &hs.server_hello_rand,
                        }, 48); // 48: The number of master secret bytes

                        if (hs.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
                            .client_random = &hs.client_hello_rand,
                        }, .{
                            .CLIENT_RANDOM = &master_secret,
                        });

                        const key_block = hmacExpandLabel(
                            P.Hmac,
                            &master_secret,
                            &.{ "key expansion", &hs.server_hello_rand, &hs.client_hello_rand },
                            @sizeOf(P.Tls_1_2),
                        );

                        const client_verify_cleartext = [1]u8{@backingInt(tls.HandshakeType.finished)} ++
                            tlsArray(u24, u8, hmacExpandLabel(
                                P.Hmac,
                                &master_secret,
                                &.{ "client finished", &p.transcript_hash.peek() },
                                P.verify_data_length,
                            ));

                        p.transcript_hash.update(&client_verify_cleartext);
                        p.version = .{ .tls_1_2 = .{
                            .expected_server_verify_data = hmacExpandLabel(
                                P.Hmac,
                                &master_secret,
                                &.{ "server finished", &p.transcript_hash.finalResult() },
                                P.verify_data_length,
                            ),
                            .app_cipher = mem.bytesToValue(P.Tls_1_2, &key_block),
                        } };
                        const pv = &p.version.tls_1_2;
                        const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                            const V = @Vector(P.AEAD.nonce_length, u8);
                            const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                            const operand: V = pad ++ @as([8]u8, @bitCast(big(@as(u64, hs.write_seq))));
                            break :nonce @as(V, pv.app_cipher.client_write_IV ++ pv.app_cipher.client_salt) ^ operand;
                        };
                        var client_verify_msg =
                            [1]u8{@backingInt(tls.ContentType.handshake)} ++
                            tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                            tlsArray(u16, u8, nonce[P.fixed_iv_length..].* ++
                                @as([client_verify_cleartext.len + P.mac_length]u8, undefined));
                        P.AEAD.encrypt(
                            client_verify_msg[client_verify_msg.len - P.mac_length - client_verify_cleartext.len ..][0..client_verify_cleartext.len],
                            client_verify_msg[client_verify_msg.len - P.mac_length ..][0..P.mac_length],
                            &client_verify_cleartext,
                            mem.toBytes(big(@as(u64, hs.write_seq))) ++ client_verify_msg[0 .. 1 + 2] ++ tlsInt(u16, client_verify_cleartext.len),
                            nonce,
                            pv.app_cipher.client_write_key,
                        );

                        hs.appendOutput(&client_key_exchange_prefix);
                        hs.appendOutput(public_key_bytes);
                        hs.appendOutput(&client_change_cipher_spec_msg);
                        hs.appendOutput(&client_verify_msg);
                    },
                }
                hs.write_seq += 1;
                hs.pending_cipher_state = .application;
                hs.state = .finished;
                return .has_output;
            },

            // CertificateVerify (TLS 1.3)
            .certificate_verify => {
                if (hs.tls_version != .tls_1_3) return .{ .err = .unexpected_message };
                if (hs.cipher_state != .handshake) return .{ .err = .unexpected_message };
                switch (hs.state) {
                    .trust_chain_established => {},
                    .certificate => return .{ .err = .handshake_failure },
                    else => return .{ .err = .unexpected_message },
                }
                switch (hs.cipher) {
                    inline else => |*p| {
                        const pad: [64]u8 = @splat(' ');
                        hs.cert_pub_key.verifySignature(handshake_decoder, &.{
                            pad ++ "TLS 1.3, server CertificateVerify\x00",
                            &p.transcript_hash.peek(),
                        }) catch return .{ .err = .decrypt_error };
                        p.transcript_hash.update(wrapped);
                    },
                }
                hs.state = .finished;
                return .needs_more_data;
            },

            .finished => {
                if (hs.cipher_state == .cleartext) return .{ .err = .unexpected_message };
                if (hs.state != .finished) return .{ .err = .unexpected_message };

                // Sending change_cipher_spec during fininshed, is for compatibility with legacy middleboxes
                const client_change_cipher_spec_msg =
                    [1]u8{@backingInt(tls.ContentType.change_cipher_spec)} ++
                    tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                    tlsArray(u16, tls.ChangeCipherSpecType, .{.change_cipher_spec});

                const app_cipher: tls.ApplicationCipher = switch (hs.cipher) {
                    inline else => |*p, tag| switch (hs.tls_version) {
                        // Based on the cipher suite
                        // We compare the server_verify_data with what we expect
                        // Build the client_verify_data message
                        // Then encrypt it
                        // Send the change_cipher_spec and finished_msg to be delivered to the server
                        // Generate client_secret and server_secret
                        // Log secrets
                        // Assemble app_ciphers to be used by the client during session
                        .tls_1_3 => app_cipher: {
                            const pv = &p.version.tls_1_3;
                            const P = @TypeOf(p.*).A;
                            handshake_decoder.ensure(P.Hmac.mac_length) catch return .{ .err = .decode_error };
                            const finished_digest = p.transcript_hash.peek();
                            p.transcript_hash.update(wrapped);
                            const expected_server_verify_data = tls.hmac(P.Hmac, &finished_digest, pv.server_finished_key);
                            if (!crypto.timing_safe.eql(
                                [P.Hmac.mac_length]u8,
                                expected_server_verify_data,
                                handshake_decoder.array(P.Hmac.mac_length).*,
                            )) return .{ .err = .decrypt_error };

                            const handshake_hash = p.transcript_hash.finalResult();
                            const verify = tls.hmac(P.Hmac, &handshake_hash, pv.client_finished_key);
                            const verify_msg_cleartext =
                                [1]u8{@backingInt(tls.HandshakeType.finished)} ++
                                tlsArray(u24, u8, verify) ++
                                [1]u8{@backingInt(tls.ContentType.handshake)};

                            const wrapped_len = verify_msg_cleartext.len + P.AEAD.tag_length;
                            var finished_msg =
                                [1]u8{@backingInt(tls.ContentType.application_data)} ++
                                tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                                tlsArray(u16, u8, @as([wrapped_len]u8, undefined));

                            const ad = finished_msg[0..tls.record_header_len];
                            const ciphertext = finished_msg[tls.record_header_len..][0..verify_msg_cleartext.len];
                            const auth_tag = finished_msg[finished_msg.len - P.AEAD.tag_length ..];
                            const nonce = pv.client_handshake_iv;
                            P.AEAD.encrypt(ciphertext, auth_tag, &verify_msg_cleartext, ad, nonce, pv.client_handshake_key);

                            hs.appendOutput(&client_change_cipher_spec_msg);
                            hs.appendOutput(&finished_msg);

                            const client_secret = hkdfExpandLabel(P.Hkdf, pv.master_secret, "c ap traffic", &handshake_hash, P.Hash.digest_length);
                            const server_secret = hkdfExpandLabel(P.Hkdf, pv.master_secret, "s ap traffic", &handshake_hash, P.Hash.digest_length);

                            if (hs.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
                                .counter = key_seq,
                                .client_random = &hs.client_hello_rand,
                            }, .{
                                .SERVER_TRAFFIC_SECRET = &server_secret,
                                .CLIENT_TRAFFIC_SECRET = &client_secret,
                            });
                            key_seq += 1;
                            break :app_cipher @unionInit(tls.ApplicationCipher, @tagName(tag), .{ .tls_1_3 = .{
                                .client_secret = client_secret,
                                .server_secret = server_secret,
                                .client_key = hkdfExpandLabel(P.Hkdf, client_secret, "key", "", P.AEAD.key_length),
                                .server_key = hkdfExpandLabel(P.Hkdf, server_secret, "key", "", P.AEAD.key_length),
                                .client_iv = hkdfExpandLabel(P.Hkdf, client_secret, "iv", "", P.AEAD.nonce_length),
                                .server_iv = hkdfExpandLabel(P.Hkdf, server_secret, "iv", "", P.AEAD.nonce_length),
                            } });
                        },

                        .tls_1_2 => app_cipher: {
                            const pv = &p.version.tls_1_2;
                            const P = @TypeOf(p.*).A;
                            handshake_decoder.ensure(P.verify_data_length) catch return .{ .err = .decode_error };
                            if (!crypto.timing_safe.eql(
                                [P.verify_data_length]u8,
                                pv.expected_server_verify_data,
                                handshake_decoder.array(P.verify_data_length).*,
                            )) return .{ .err = .decrypt_error };
                            break :app_cipher @unionInit(tls.ApplicationCipher, @tagName(tag), .{ .tls_1_2 = pv.app_cipher });
                        },

                        else => unreachable,
                    },
                };
                if (hs.ssl_key_log) |ssl_key_log| ssl_key_log.* = .{
                    .client_key_seq = key_seq,
                    .server_key_seq = key_seq,
                    .client_random = hs.client_hello_rand,
                    .writer = ssl_key_log.writer,
                };
                hs.read_seq = switch (hs.tls_version) {
                    .tls_1_3 => 0,
                    .tls_1_2 => hs.read_seq,
                    else => unreachable,
                };
                hs.write_seq = switch (hs.tls_version) {
                    .tls_1_3 => 0,
                    .tls_1_2 => hs.write_seq,
                    else => unreachable,
                };

                return .{ .complete = .{ .app_cipher = app_cipher, .post_hs_data = undefined, .fin_msg = undefined } };
            },

            else => return .{ .err = .unexpected_message },
        }
        return .needs_more_data;
    }
};

const KeyShare = struct {
    ml_kem768_kp: crypto.kem.ml_kem.MLKem768.KeyPair,
    secp256r1_kp: crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair,
    secp384r1_kp: crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair,
    x25519_kp: crypto.dh.X25519.KeyPair,
    sk_buf: [sk_max_len]u8,
    sk_len: std.math.IntFittingRange(0, sk_max_len),

    const sk_max_len = @max(
        crypto.dh.X25519.shared_length + crypto.kem.ml_kem.MLKem768.shared_length,
        crypto.ecc.P256.scalar.encoded_length,
        crypto.ecc.P384.scalar.encoded_length,
        crypto.dh.X25519.shared_length,
    );

    fn init(seed: *const [176]u8) error{IdentityElement}!KeyShare {
        return .{
            .ml_kem768_kp = try .generateDeterministic(seed[0..64].*),
            .secp256r1_kp = try .generateDeterministic(seed[64..96].*),
            .secp384r1_kp = try .generateDeterministic(seed[96..144].*),
            .x25519_kp = .generateDeterministic(seed[144..176].*),
            .sk_buf = undefined,
            .sk_len = 0,
        };
    }

    fn exchange(
        ks: *KeyShare,
        named_group: tls.NamedGroup,
        server_pub_key: []const u8,
    ) error{ TlsIllegalParameter, TlsDecryptFailure }!void {
        switch (named_group) {
            .x25519_ml_kem768 => {
                const hksl = crypto.kem.ml_kem.MLKem768.ciphertext_length;
                const xksl = hksl + crypto.dh.X25519.public_length;
                if (server_pub_key.len != xksl) return error.TlsIllegalParameter;

                const hsk = ks.ml_kem768_kp.secret_key.decaps(server_pub_key[0..hksl]) catch
                    return error.TlsDecryptFailure;
                const xsk = crypto.dh.X25519.scalarmult(ks.x25519_kp.secret_key, server_pub_key[hksl..xksl].*) catch
                    return error.TlsDecryptFailure;
                @memcpy(ks.sk_buf[0..hsk.len], &hsk);
                @memcpy(ks.sk_buf[hsk.len..][0..xsk.len], &xsk);
                ks.sk_len = hsk.len + xsk.len;
            },
            .secp256r1 => {
                const PublicKey = crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey;
                const pk = PublicKey.fromSec1(server_pub_key) catch return error.TlsDecryptFailure;
                const mul = pk.p.mulPublic(ks.secp256r1_kp.secret_key.bytes, .big) catch
                    return error.TlsDecryptFailure;
                const sk = mul.affineCoordinates().x.toBytes(.big);
                @memcpy(ks.sk_buf[0..sk.len], &sk);
                ks.sk_len = sk.len;
            },
            .secp384r1 => {
                const PublicKey = crypto.sign.ecdsa.EcdsaP384Sha384.PublicKey;
                const pk = PublicKey.fromSec1(server_pub_key) catch return error.TlsDecryptFailure;
                const mul = pk.p.mulPublic(ks.secp384r1_kp.secret_key.bytes, .big) catch
                    return error.TlsDecryptFailure;
                const sk = mul.affineCoordinates().x.toBytes(.big);
                @memcpy(ks.sk_buf[0..sk.len], &sk);
                ks.sk_len = sk.len;
            },
            .x25519 => {
                const ksl = crypto.dh.X25519.public_length;
                if (server_pub_key.len != ksl) return error.TlsIllegalParameter;
                const sk = crypto.dh.X25519.scalarmult(ks.x25519_kp.secret_key, server_pub_key[0..ksl].*) catch
                    return error.TlsDecryptFailure;
                @memcpy(ks.sk_buf[0..sk.len], &sk);
                ks.sk_len = sk.len;
            },
            else => return error.TlsIllegalParameter,
        }
    }

    fn getSharedSecret(ks: *const KeyShare) ?[]const u8 {
        return if (ks.sk_len > 0) ks.sk_buf[0..ks.sk_len] else null;
    }
};

const CertificatePublicKey = struct {
    algo: Certificate.AlgorithmCategory,
    buf: [600]u8,
    len: u16,

    fn init(
        cert_pub_key: *CertificatePublicKey,
        algo: Certificate.AlgorithmCategory,
        pub_key: []const u8,
    ) error{CertificatePublicKeyInvalid}!void {
        if (pub_key.len > cert_pub_key.buf.len) return error.CertificatePublicKeyInvalid;
        cert_pub_key.algo = algo;
        @memcpy(cert_pub_key.buf[0..pub_key.len], pub_key);
        cert_pub_key.len = @intCast(pub_key.len);
    }

    const VerifyError = error{ TlsDecodeError, TlsBadSignatureScheme, InvalidEncoding } ||
        // ecdsa
        crypto.errors.EncodingError ||
        crypto.errors.NotSquareError ||
        crypto.errors.NonCanonicalError ||
        SchemeEcdsa(.ecdsa_secp256r1_sha256).Signature.VerifyError ||
        SchemeEcdsa(.ecdsa_secp384r1_sha384).Signature.VerifyError ||
        // rsa
        error{TlsBadRsaSignatureBitCount} ||
        Certificate.rsa.PublicKey.ParseDerError ||
        Certificate.rsa.PublicKey.FromBytesError ||
        Certificate.rsa.PSSSignature.VerifyError ||
        Certificate.rsa.PKCS1v1_5Signature.VerifyError ||
        // eddsa
        SchemeEddsa(.ed25519).Signature.VerifyError;

    fn verifySignature(
        cert_pub_key: *const CertificatePublicKey,
        sigd: *tls.Decoder,
        msg: []const []const u8,
    ) VerifyError!void {
        const pub_key = cert_pub_key.buf[0..cert_pub_key.len];

        try sigd.ensure(2 + 2);
        const scheme = sigd.decode(tls.SignatureScheme);
        const sig_len = sigd.decode(u16);
        try sigd.ensure(sig_len);
        const encoded_sig = sigd.slice(sig_len);

        if (cert_pub_key.algo != @as(Certificate.AlgorithmCategory, switch (scheme) {
            .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            => .X9_62_id_ecPublicKey,
            .rsa_pkcs1_sha256,
            .rsa_pkcs1_sha384,
            .rsa_pkcs1_sha512,
            .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            .rsa_pkcs1_sha1,
            => .rsaEncryption,
            .rsa_pss_pss_sha256,
            .rsa_pss_pss_sha384,
            .rsa_pss_pss_sha512,
            => .rsassa_pss,
            else => return error.TlsBadSignatureScheme,
        })) return error.TlsBadSignatureScheme;

        switch (scheme) {
            inline .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            => |comptime_scheme| {
                const Ecdsa = SchemeEcdsa(comptime_scheme);
                const sig = try Ecdsa.Signature.fromDer(encoded_sig);
                const key = try Ecdsa.PublicKey.fromSec1(pub_key);
                var ver = try sig.verifier(key);
                for (msg) |part| ver.update(part);
                try ver.verify();
            },
            inline .rsa_pkcs1_sha256,
            .rsa_pkcs1_sha384,
            .rsa_pkcs1_sha512,
            .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            .rsa_pss_pss_sha256,
            .rsa_pss_pss_sha384,
            .rsa_pss_pss_sha512,
            .rsa_pkcs1_sha1,
            => |comptime_scheme| {
                const RsaSignature = SchemeRsa(comptime_scheme);
                const Hash = SchemeHash(comptime_scheme);
                const PublicKey = Certificate.rsa.PublicKey;
                const components = try PublicKey.parseDer(pub_key);
                const exponent = components.exponent;
                const modulus = components.modulus;
                switch (modulus.len) {
                    inline 128, 256, 384, 512 => |modulus_len| {
                        const key: PublicKey = try .fromBytes(exponent, modulus);
                        const sig = RsaSignature.fromBytes(modulus_len, encoded_sig);
                        try RsaSignature.concatVerify(modulus_len, &sig, msg, key, Hash);
                    },
                    else => return error.TlsBadRsaSignatureBitCount,
                }
            },
            inline .ed25519 => |comptime_scheme| {
                const Eddsa = SchemeEddsa(comptime_scheme);
                if (encoded_sig.len != Eddsa.Signature.encoded_length) return error.InvalidEncoding;
                const sig = Eddsa.Signature.fromBytes(encoded_sig[0..Eddsa.Signature.encoded_length].*);
                if (pub_key.len != Eddsa.PublicKey.encoded_length) return error.InvalidEncoding;
                const key = try Eddsa.PublicKey.fromBytes(pub_key[0..Eddsa.PublicKey.encoded_length].*);
                var ver = try sig.verifier(key);
                for (msg) |part| ver.update(part);
                try ver.verify();
            },
            else => unreachable,
        }
    }
};

fn SchemeEcdsa(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .ecdsa_secp256r1_sha256 => crypto.sign.ecdsa.EcdsaP256Sha256,
        .ecdsa_secp384r1_sha384 => crypto.sign.ecdsa.EcdsaP384Sha384,
        else => @compileError("bad ecdsa scheme"),
    };
}

fn SchemeRsa(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .rsa_pkcs1_sha256,
        .rsa_pkcs1_sha384,
        .rsa_pkcs1_sha512,
        .rsa_pkcs1_sha1,
        => Certificate.rsa.PKCS1v1_5Signature,
        .rsa_pss_rsae_sha256,
        .rsa_pss_rsae_sha384,
        .rsa_pss_rsae_sha512,
        .rsa_pss_pss_sha256,
        .rsa_pss_pss_sha384,
        .rsa_pss_pss_sha512,
        => Certificate.rsa.PSSSignature,
        else => @compileError("bad rsa scheme"),
    };
}

fn SchemeEddsa(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .ed25519 => crypto.sign.Ed25519,
        else => @compileError("bad eddsa scheme"),
    };
}

fn SchemeHash(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .rsa_pkcs1_sha256,
        .ecdsa_secp256r1_sha256,
        .rsa_pss_rsae_sha256,
        .rsa_pss_pss_sha256,
        => crypto.hash.sha2.Sha256,
        .rsa_pkcs1_sha384,
        .ecdsa_secp384r1_sha384,
        .rsa_pss_rsae_sha384,
        .rsa_pss_pss_sha384,
        => crypto.hash.sha2.Sha384,
        .rsa_pkcs1_sha512,
        .ecdsa_secp521r1_sha512,
        .rsa_pss_rsae_sha512,
        .rsa_pss_pss_sha512,
        => crypto.hash.sha2.Sha512,
        .rsa_pkcs1_sha1,
        .ecdsa_sha1,
        => crypto.hash.Sha1,
        else => @compileError("bad hash scheme"),
    };
}

// Mirrors tls/Client.zig

/// The priority order here is chosen based on what crypto algorithms Zig has
/// available in the standard library as well as what is faster. Following are
/// a few data points on the relative performance of these algorithms.
///
/// Measurement taken with 0.11.0-dev.810+c2f5848fe
/// on x86_64-linux Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz:
/// zig run .lib/std/crypto/benchmark.zig -OReleaseFast
///       aegis-128l:      15382 MiB/s
///        aegis-256:       9553 MiB/s
///       aes128-gcm:       3721 MiB/s
///       aes256-gcm:       3010 MiB/s
/// chacha20Poly1305:        597 MiB/s
///
/// Measurement taken with 0.11.0-dev.810+c2f5848fe
/// on x86_64-linux Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz:
/// zig run .lib/std/crypto/benchmark.zig -OReleaseFast -mcpu=baseline
///       aegis-128l:        629 MiB/s
/// chacha20Poly1305:        529 MiB/s
///        aegis-256:        461 MiB/s
///       aes128-gcm:        138 MiB/s
///       aes256-gcm:        120 MiB/s
const cipher_suites = if (crypto.core.aes.has_hardware_support)
    tlsArray(u16, tls.CipherSuite, .{
        .AEGIS_128L_SHA256,
        .AEGIS_256_SHA512,
        .AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    })
else
    tlsArray(u16, tls.CipherSuite, .{
        .CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        .AEGIS_128L_SHA256,
        .AEGIS_256_SHA512,
        .AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    });

fn logSecrets(w: *Writer, context: anytype, secrets: anytype) void {
    inline for (@typeInfo(@TypeOf(secrets)).@"struct".field_names) |field_name| w.print("{s}" ++
        (if (@hasField(@TypeOf(context), "counter")) "_{d}" else "") ++ " {x} {x}\n", .{field_name} ++
        (if (@hasField(@TypeOf(context), "counter")) .{context.counter} else .{}) ++ .{
        context.client_random,
        @field(secrets, field_name),
    }) catch {};
}

fn big(x: anytype) @TypeOf(x) {
    return switch (native_endian) {
        .big => x,
        .little => @byteSwap(x),
    };
}

fn encrypt_1_3(
    comptime Aead: type,
    key: [Aead.key_length]u8,
    iv: [Aead.nonce_length]u8,
    write_seq: *u24,
    cleartext_with_inner_ct: []const u8,
    out: []u8,
) struct { len: u15, need_key_update: bool } {
    const ciphertext_len = cleartext_with_inner_ct.len + Aead.tag_length;
    const record_len: u15 = @intCast(ciphertext_len + tls.record_header_len);

    assert(out.len >= record_len);
    assert(out.len >= alert_record_len);

    const ad = out[0..tls.record_header_len];
    ad.* = [1]u8{@backingInt(tls.ContentType.application_data)} ++
        tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
        tlsInt(u16, @intCast(ciphertext_len));

    const ciphertext = out[tls.record_header_len..][0..cleartext_with_inner_ct.len];
    const auth_tag = out[tls.record_header_len + cleartext_with_inner_ct.len ..][0..Aead.tag_length];
    const nonce = nonce: {
        const V = @Vector(Aead.nonce_length, u8);
        const pad: [Aead.nonce_length - 8]u8 = @splat(0);
        const operand: V = pad ++ mem.toBytes(big(@as(u64, write_seq.*)));
        break :nonce @as(V, iv) ^ operand;
    };
    Aead.encrypt(ciphertext, auth_tag, cleartext_with_inner_ct, ad, nonce, key);
    write_seq.* += 1;

    return .{ .len = record_len, .need_key_update = write_seq.* >= 16_000_000 };
}

fn encrypt_1_2(
    comptime P: type,
    pv: P.Tls_1_2,
    content_type: tls.ContentType,
    write_seq: *u24,
    plaintext: []const u8,
    out: []u8,
) error{TlsAlertInsufficientSecurity}!u15 {
    const body_len = P.record_iv_length + plaintext.len + P.mac_length;
    const record_len: u15 = @intCast(tls.record_header_len + body_len);
    assert(record_len <= out.len);

    const header = out[0..tls.record_header_len];
    header.* = [1]u8{@backingInt(content_type)} ++
        tlsInt(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
        tlsInt(u16, @intCast(body_len));

    const ad = mem.toBytes(big(@as(u64, write_seq.*))) ++ header[0 .. 1 + 2] ++ tlsInt(u16, @intCast(plaintext.len));
    const nonce: [P.AEAD.nonce_length]u8 = nonce: {
        const V = @Vector(P.AEAD.nonce_length, u8);
        const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
        const operand: V = pad ++ @as([8]u8, @bitCast(big(@as(u64, write_seq.*))));
        break :nonce @as(V, pv.client_write_IV ++ pv.client_salt) ^ operand;
    };
    const record_iv = out[tls.record_header_len..][0..P.record_iv_length];
    record_iv.* = nonce[P.fixed_iv_length..].*;

    const ciphertext = out[tls.record_header_len + P.record_iv_length ..][0..plaintext.len];
    const auth_tag = out[tls.record_header_len + P.record_iv_length + plaintext.len ..][0..P.mac_length];
    P.AEAD.encrypt(ciphertext, auth_tag, plaintext, ad, nonce, pv.client_write_key);
    write_seq.* += 1;
    if (write_seq.* == max(u24)) return error.TlsAlertInsufficientSecurity;
    return record_len;
}

pub const SessionResult = union(enum) {
    /// Encrypted/Decrypted bytes length. If `text_len` == 0, request more data from the server
    text_len: u16,
    /// Receive the parsed input from u16, then
    /// Call acknowledgeKeyRotation()
    key_update: u16,
    /// Server sent close_notify. Call close(Description.close_notify).
    closed: u16,
    /// Unrecoverable error. Call close(e)
    /// 10 times out of 11, if you get an internal error, you did not
    /// provide sufficient memory. Provide min_buffer_len
    err: tls.Alert.Description,
};

// I'm not bothered about being memory optimal with Handshake
// since it is completed in milliseconds and its memory can be assigned from
// the stack. But I'm trying to be memory optimal with Session.
// Sessions can live for a long time, and in memory-constrained
// environments like embedded targets, it helps if it is optimized.
//
// 1. The Session struct follows DOD principles. I've not made them
// as tight as possible, but if you look at it, it has an alignment
// of four, and the alignment of all items are currently the multiple of
// four. If I have to add more items to this struct,
// i. I'll make tls_version a bool.
// ii. I can take advantage of a packed struct,
// that is if it will make a difference given the total size of the struct.
//
// 2. I have the idea to make `min_buffer_len` less of a requirement.
// I can do this by enforcing out.len >= data.len + overhead_len instead
// and with the additional context that each user have about the environment
// they work in, they can optimize how much memory they have to provide.
// To enable this, a function like this will be provided:
// ```pub fn calculateOverhead(cipher: tls.ApplicationCipher) usize {
//     return switch (cipher) {
//         inline else => |p| tls.record_header_len + @sizeOf(tls.ContentType) + @TypeOf(p).AEAD.tag_length,
//     };
// }```
// But then, when you think about it, even if you're holding 4096 connections
// The cost is essentially 4096 * ~16kib = 4 MiB which is negligible,
// and most embedded targets will hold only 1.
pub const Session = struct {
    is_closed: bool = false,
    allow_truncation_attacks: bool = false,
    cipher: tls.ApplicationCipher,
    in_buf: [min_buffer_len]u8 = undefined,
    in_len: u16 = 0, //assert < tls.max_ciphertext_len
    tls_version: tls.ProtocolVersion,
    // This implementation limits read and write sequence to 16 million
    // before a key update, and 16_777_216 (1 << 24) before an error.
    // Based on this Paper: https://eprint.iacr.org/2024/051.pdf,
    // this is good enough for ChaCha20Poly1305 but esp. for AES-GCM.
    // Looking at some Libsodium doc for
    // AEGIS: https://libsodium.gitbook.io/doc/secret-key_cryptography/aead/aegis-128l
    // 1 << 48 Would be recommended for AEGIS-128L (which this implementation advertises first)
    //
    // Key updates are only triggered by the write_seq branch, because then,
    // we can append it to the outgoing message and when the server sends an
    // update_not_requested key update, we can rotate our keys.
    // Appending it to the read_seq branch will introduce undue complexity because
    // with the read_seq, we're decrypting a message and sending it to the application
    // we'd have to suspend decryption, request an output buffer, then send a key update request.
    // We could lose the decrypted data in the process.
    //
    // On critical paths like close, encrypt_1_2 may fail if the
    // write_seq hits 1 << 24. This will be a very rare edge case, but it is possible.
    read_seq: u24,
    write_seq: u24,

    pub fn init(
        /// Assign the output of hs_complete.app_cipher to the session
        cipher: tls.ApplicationCipher,
        /// assign hs.tls_version
        tls_version: tls.ProtocolVersion,
        /// assign hs.read_seq
        read_seq: u24,
        /// assign hs.write_seq
        write_seq: u24,
        allow_truncation_attacks: bool,
    ) Session {
        return .{
            .cipher = cipher,
            .tls_version = tls_version,
            .read_seq = read_seq,
            .write_seq = write_seq,
            .allow_truncation_attacks = allow_truncation_attacks,
        };
    }

    inline fn shiftInput(s: *Session, data: *[]const u8, target: u16) bool {
        const rem = @min(target - s.in_len, data.*.len);
        @memcpy(s.in_buf[s.in_len..][0..rem], data.*[0..rem]);
        s.in_len += @intCast(rem);
        data.* = data.*[rem..];
        return s.in_len >= target;
    }

    inline fn recordTotal(input: []const u8) error{Overflow}!u16 {
        const record_len = mem.readInt(u16, input[3..5], .big);
        if (record_len > tls.max_ciphertext_len) return error.Overflow;
        return tls.record_header_len + record_len;
    }

    /// Receives encrypted bytes from the network.
    /// Returns what the caller should do next.
    /// Minimum memory space provided to out should be 2 * `min_buffer_len`
    pub fn feed(s: *Session, data: []const u8, out: []u8) SessionResult {
        assert(s.is_closed == false);
        if (data.len == 0) {
            if (s.allow_truncation_attacks) {
                s.is_closed = true;
                return .{ .closed = 0 };
            }
            return .{ .err = .close_notify };
        }
        if (s.is_closed) return .{ .err = .unexpected_message };
        if (data.len > out.len) return .{ .err = .internal_error };
        if (out.len < tls.max_ciphertext_record_len * 2) return .{ .err = .internal_error };
        if (data.len > tls.max_ciphertext_record_len * 2) return .{ .err = .record_overflow };

        var input = data;
        var out_offset: u16 = 0;
        var got_key_update = false;

        if (s.in_len > 0) {
            // This code branch can only be reached when in_buf does not complete a full record from the previous
            // run. Hence we copy and decrypt the rest of the data needed and in_len becomes zero as we head
            // into the loop.
            if (s.in_len < tls.record_header_len) {
                if (!s.shiftInput(&input, tls.record_header_len)) return .{ .text_len = out_offset };
            }
            const record_total = recordTotal(s.in_buf[0..s.in_len]) catch return .{ .err = .record_overflow };

            if (!s.shiftInput(&input, record_total)) return .{ .text_len = out_offset };

            const result = s.decryptRecord(s.in_buf[0..record_total], out[out_offset..]);
            switch (result) {
                .text_len => |n| out_offset += n,
                .key_update => got_key_update = true, // We need to continue decrypting all of the messages that were sent as part of this response, while tracking key update request
                .closed => return .{ .closed = out_offset },
                .err => |e| return .{ .err = e },
            }
            s.in_len = 0;
        }
        while (input.len >= tls.record_header_len) {
            const record_total = recordTotal(input) catch return .{ .err = .record_overflow };
            if (input.len < record_total) break;

            const result = s.decryptRecord(input[0..record_total], out[out_offset..]);
            switch (result) {
                .text_len => |n| out_offset += n,
                .key_update => got_key_update = true,
                .closed => return .{ .closed = out_offset },
                .err => |e| return .{ .err = e },
            }
            input = input[record_total..];
        }
        if (input.len > 0) {
            @memcpy(s.in_buf[0..input.len], input);
            s.in_len = @intCast(input.len);
        }
        if (got_key_update) return .{ .key_update = out_offset };
        return .{ .text_len = out_offset };
    }

    fn decryptRecord(
        session: *Session,
        record: []const u8, // one complete TLS record
        out: []u8,
    ) SessionResult {
        if (session.is_closed) return .{ .err = .unexpected_message };

        assert(record.len >= tls.record_header_len);
        const body_len = mem.readInt(u16, record[3..5], .big);
        assert(record.len == tls.record_header_len + body_len);

        if (body_len > tls.max_ciphertext_len) return .{ .err = .record_overflow };

        const body = record[tls.record_header_len..][0..body_len];

        return switch (session.tls_version) {
            .tls_1_3 => session.decrypt_1_3(
                record[0..tls.record_header_len].*,
                body,
                out,
            ),
            .tls_1_2 => session.decrypt_1_2(
                @fromBackingInt(@intCast(record[0])),
                record[0..tls.record_header_len],
                body,
                out,
            ),
            else => unreachable,
        };
    }

    /// When you have data to send to the server, call
    /// `encryptRecord()` before sending it to the server.
    /// Minimum memory space provided to `out` should be `min_buffer_len`.
    /// `plaintext` should not be larger than tls.max_ciphertext_inner_record_len
    /// It can be chunked and sent within the specified size.
    pub fn encryptRecord(
        session: *Session,
        plaintext: []const u8,
        out: []u8,
    ) SessionResult {
        if (session.is_closed) return .{ .err = .internal_error };
        if (plaintext.len < 1) return .{ .err = .internal_error };
        if (plaintext.len > tls.max_ciphertext_inner_record_len) return .{ .err = .internal_error };
        if (out.len < min_buffer_len) return .{ .err = .internal_error };

        var encrypted: u15 = 0;
        var plaintext_offset: u15 = 0;

        while (plaintext_offset < plaintext.len) {
            const chunk_len = @min(plaintext.len - plaintext_offset, tls.max_ciphertext_inner_record_len);
            const chunk = plaintext[plaintext_offset..][0..chunk_len];
            switch (session.tls_version) {
                .tls_1_3 => {
                    var buf: [tls.max_ciphertext_inner_record_len + 1]u8 = undefined;
                    @memcpy(buf[0..chunk_len], chunk);
                    buf[chunk_len] = @backingInt(tls.ContentType.application_data);
                    switch (session.cipher) {
                        inline else => |*p| {
                            const P = @TypeOf(p.*);
                            const result = encrypt_1_3(
                                P.AEAD,
                                p.tls_1_3.client_key,
                                p.tls_1_3.client_iv,
                                &session.write_seq,
                                buf[0 .. chunk_len + 1],
                                out,
                            );
                            encrypted += result.len;
                            if (result.need_key_update) {
                                const key_message_len = requestKeyUpdate(session, out[encrypted..]) catch |err| switch (err) {
                                    error.WrongVersion => return .{ .err = .unexpected_message },
                                    error.InsufficientMemory => return .{ .err = .internal_error },
                                };
                                encrypted += key_message_len;
                            }
                        },
                    }
                },
                .tls_1_2 => {
                    switch (session.cipher) {
                        inline else => |*p| {
                            const P = @TypeOf(p.*);
                            encrypted += encrypt_1_2(
                                P,
                                p.tls_1_2,
                                .application_data,
                                &session.write_seq,
                                chunk,
                                out,
                            ) catch return .{ .err = .insufficient_security };
                        },
                    }
                },
                else => unreachable,
            }
            plaintext_offset += chunk_len;
        }

        assert(encrypted > 0);
        assert(encrypted <= out.len);

        return .{ .text_len = encrypted };
    }

    /// Used to gracefully shutdown the connection or notify the server on error.
    /// Minimum memory space provided to out should be `alert_record_len`
    ///
    /// Sample Usage:
    /// ```
    /// switch (session.close(Desctiption.close_notify, &conn.send_buf)) {
    ///     .text_len => |len| {
    ///         assert(len <= client_tls.alert_record_len);
    ///         assert(len > 0);
    ///         _ = try ring.send(conn.id, conn.fd, conn.send_buf[0..len], 0);
    ///     },
    ///    else => return error.TlsCloseFailed,
    /// }
    /// ```
    pub fn close(session: *Session, description: tls.Alert.Description, out: []u8) SessionResult {
        if (out.len < alert_record_len) return .{ .err = .internal_error };

        const alert = [_]u8{
            @backingInt(tls.Alert.Level.fatal),
            @backingInt(description),
        };

        switch (session.tls_version) {
            .tls_1_3 => switch (session.cipher) {
                inline else => |*p| {
                    const P = @TypeOf(p.*);

                    var inner_ct_buf: [alert.len + 1]u8 = undefined;
                    @memcpy(inner_ct_buf[0..alert.len], &alert);
                    inner_ct_buf[alert.len] = @backingInt(tls.ContentType.alert);

                    const result = encrypt_1_3(P.AEAD, p.tls_1_3.client_key, p.tls_1_3.client_iv, &session.write_seq, inner_ct_buf[0 .. alert.len + 1], out);
                    return .{ .text_len = result.len };
                },
            },

            .tls_1_2 => switch (session.cipher) {
                inline else => |*p| {
                    const P = @TypeOf(p.*);
                    const result = encrypt_1_2(P, p.tls_1_2, .alert, &session.write_seq, &alert, out) catch return .{
                        .err = .insufficient_security,
                    };
                    return .{ .text_len = result };
                },
            },
            else => unreachable,
        }
    }

    /// This client will echo back the same alert the server sent.
    /// But this is fine because ideally, the server is no longer listening.
    /// This is done because the application needs to know what alert it got
    /// and needs to tell a close_notify apart from a regular alert
    fn parseAlert(session: *Session, body: []const u8) SessionResult {
        if (body.len != 2) return .{ .err = .decode_error };
        const alert: tls.Alert = .{
            .level = @fromBackingInt(@intCast(body[0])),
            .description = @fromBackingInt(@intCast(body[1])),
        };

        switch (alert.description) {
            .close_notify => {
                session.is_closed = true;
                return .{ .closed = 0 };
            },
            else => return .{ .err = alert.description },
        }
    }

    fn decrypt_1_3(session: *Session, ad: [tls.record_header_len]u8, body: []const u8, out: []u8) SessionResult {
        if (@as(tls.ContentType, @fromBackingInt(@intCast(ad[0]))) != .application_data) return .{ .err = .unexpected_message };
        if (ad.len != tls.record_header_len) return .{ .err = .unexpected_message };

        switch (session.cipher) {
            inline else => |*p| {
                const pv = &p.tls_1_3;
                const P = @TypeOf(p.*);

                if (body.len < P.AEAD.tag_length) return .{ .err = .bad_record_mac };

                const ciphertext_len = body.len - P.AEAD.tag_length;
                if (ciphertext_len > out.len) return .{ .err = .record_overflow };

                const ciphertext = body[0..ciphertext_len];
                const auth_tag = body[ciphertext_len..][0..P.AEAD.tag_length].*;

                const nonce = nonce: {
                    const V = @Vector(P.AEAD.nonce_length, u8);
                    const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                    const operand: V = pad ++ mem.toBytes(big(@as(u64, session.read_seq)));
                    break :nonce @as(V, pv.server_iv) ^ operand;
                };

                const cleartext = out[0..ciphertext_len];
                P.AEAD.decrypt(cleartext, ciphertext, auth_tag, &ad, nonce, pv.server_key) catch
                    return .{ .err = .bad_record_mac };
                session.read_seq = std.math.add(u24, session.read_seq, 1) catch
                    return .{ .err = .insufficient_security };
                var msg = @constCast(mem.trimEnd(u8, cleartext, "\x00"));
                if (msg.len == 0) return .{ .err = .decode_error }; // .needs_more_data
                const msg_len: u15 = @intCast(msg.len - 1);
                const inner_content_type: tls.ContentType = @fromBackingInt(@intCast(msg[msg_len]));

                switch (inner_content_type) {
                    .application_data => return .{ .text_len = msg_len },
                    .alert => return session.parseAlert(msg[0..msg_len]),
                    .handshake => return session.handlePostHandshake_1_3(msg[0..msg_len]),
                    else => return .{ .err = .unexpected_message },
                }
            },
        }
    }

    fn decrypt_1_2(
        session: *Session,
        content_type: tls.ContentType,
        record_header: []const u8,
        body: []const u8,
        out: []u8,
    ) SessionResult {
        switch (session.cipher) {
            inline else => |*p| {
                const pv = &p.tls_1_2;
                const P = @TypeOf(p.*);
                if (body.len < P.record_iv_length + P.mac_length) return .{ .err = .record_overflow };
                const msg_len: u16 = @intCast(body.len - P.record_iv_length - P.mac_length);
                const ad = mem.toBytes(big(@as(u64, session.read_seq))) ++
                    record_header[0 .. 1 + 2] ++
                    mem.toBytes(big(@as(u16, msg_len)));
                const record_iv = body[0..P.record_iv_length].*;
                const masked_read_seq = session.read_seq & comptime std.math.shl(u24, std.math.maxInt(u24), 8 * P.record_iv_length);
                // Nonce construction can be refactored into a function with the P, seq and iv as parameters.
                const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                    const V = @Vector(P.AEAD.nonce_length, u8);
                    const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                    const operand: V = pad ++ @as([8]u8, @bitCast(big(@as(u64, masked_read_seq))));
                    break :nonce @as(V, pv.server_write_IV ++ record_iv) ^ operand;
                };
                const ciphertext = body[P.record_iv_length..][0..msg_len];
                const auth_tag = body[P.record_iv_length + msg_len ..][0..P.mac_length].*;
                const cleartext = out[0..msg_len];
                P.AEAD.decrypt(cleartext, ciphertext, auth_tag, ad, nonce, pv.server_write_key) catch return .{ .err = .bad_record_mac };
                session.read_seq = std.math.add(u24, session.read_seq, 1) catch return .{ .err = .insufficient_security };
                switch (content_type) {
                    .application_data => return .{ .text_len = @intCast(cleartext.len) },
                    .alert => return session.parseAlert(body),
                    else => return .{ .err = .unexpected_message },
                }
            },
        }
    }

    fn handlePostHandshake_1_3(session: *Session, cleartext: []u8) SessionResult {
        var posthsd = Decoder.fromTheirSlice(cleartext);
        while (!posthsd.eof()) {
            posthsd.ensure(4) catch return .{ .err = .decode_error };
            const handshake_type = posthsd.decode(tls.HandshakeType);
            const handshake_len = posthsd.decode(u24);
            var hsd = posthsd.sub(handshake_len) catch return .{ .err = .decode_error };
            switch (handshake_type) {
                .new_session_ticket => {
                    // This client implementation ignores new session tickets as does std.crypto.tls.Client.
                    // This should be implemented eventually. It could be useful in reducing handshakes.
                },
                .key_update => {
                    // https://datatracker.ietf.org/doc/html/rfc9846#section-6.2:~:text=Both%20sender%20and%20receiver%20MUST%20encrypt%20their%20KeyUpdate%20messages%20with%20the%20old%20keys.%20Additionally%2C%20both%20sides%20MUST%20enforce%20that%20a%20KeyUpdate%20with%20the%20old%20key%20is%20received%20before%20accepting%20any%20messages%20encrypted%20with%20the%20new%20key.%20Failure%20to%20do%20so%20may%20allow%20message%20truncation%20attacks.
                    // First, put a message in 'out' using the old keys
                    // telling the server to rotate their key
                    // When they acknowledge, rotate yours.
                    hsd.ensure(1) catch return .{ .err = .decode_error };
                    switch (hsd.decode(tls.KeyUpdateRequest)) {
                        .update_requested => return .{ .key_update = 0 },
                        .update_not_requested => session.rotateKeys(),
                        _ => return .{ .err = .illegal_parameter },
                    }
                },
                else => return .{ .err = .unexpected_message },
            }
        }
        return .{ .text_len = 0 }; // .needs_more_data
    }

    fn rotateKeys(session: *Session) void {
        switch (session.cipher) {
            inline else => |*p| {
                const pv = &p.tls_1_3;
                const P = @TypeOf(p.*);
                pv.server_secret = hkdfExpandLabel(P.Hkdf, pv.server_secret, "traffic upd", "", P.Hash.digest_length);
                pv.server_key = hkdfExpandLabel(P.Hkdf, pv.server_secret, "key", "", P.AEAD.key_length);
                pv.server_iv = hkdfExpandLabel(P.Hkdf, pv.server_secret, "iv", "", P.AEAD.nonce_length);

                pv.client_secret = hkdfExpandLabel(P.Hkdf, pv.client_secret, "traffic upd", "", P.Hash.digest_length);
                pv.client_key = hkdfExpandLabel(P.Hkdf, pv.client_secret, "key", "", P.AEAD.key_length);
                pv.client_iv = hkdfExpandLabel(P.Hkdf, pv.client_secret, "iv", "", P.AEAD.nonce_length);

                // This Session implementation intentionally does not support
                // ssl_key_log because it will only be used after every 16 million
                // req/res. The memory cost and degradation in user experience
                // isn't worth it. If we supported it though, it will be written like this:
                // if (ssl_key_log) |key_log| logSecrets(key_log.writer, .{
                //     .counter = key_log.clientCounter(),
                //     .client_random = &key_log.client_random,
                // }, .{ .SERVER_TRAFFIC_SECRET = &pv.server_secret, .CLIENT_TRAFFIC_SECRET = &pv.client_secret });
            },
        }
        session.read_seq = 0;
        session.write_seq = 0;
    }

    fn requestKeyUpdate(session: *Session, out: []u8) !u15 {
        if (session.tls_version != .tls_1_3) return error.WrongVersion;
        if (out.len < key_update_record_len) return error.InsufficientMemory;

        const payload =
            tlsInt(u8, @backingInt(tls.HandshakeType.key_update)) ++
            tlsInt(u24, @sizeOf(tls.KeyUpdateRequest)) ++
            tlsInt(u8, @backingInt(tls.KeyUpdateRequest.update_requested)) ++
            tlsInt(u8, @backingInt(tls.ContentType.handshake));

        const result = switch (session.cipher) {
            inline else => |*p| res: {
                const P = @TypeOf(p.*);
                break :res encrypt_1_3(P.AEAD, p.tls_1_3.client_key, p.tls_1_3.client_iv, &session.write_seq, &payload, out);
            },
        };

        return result.len;
    }

    /// When you receive .key_update, call this function with a minimum of `key_update_record_len`
    /// handed to out
    pub fn acknowledgeKeyUpdate(session: *Session, out: []u8) SessionResult {
        assert(session.is_closed == false);
        if (session.tls_version != .tls_1_3) return .{ .err = .unexpected_message };
        if (out.len < key_update_record_len) return .{ .err = .internal_error };

        const payload =
            tlsInt(u8, @backingInt(tls.HandshakeType.key_update)) ++
            tlsInt(u24, @sizeOf(tls.KeyUpdateRequest)) ++
            tlsInt(u8, @backingInt(tls.KeyUpdateRequest.update_not_requested)) ++
            tlsInt(u8, @backingInt(tls.ContentType.handshake));

        const result = switch (session.cipher) {
            inline else => |*p| res: {
                const P = @TypeOf(p.*);
                break :res encrypt_1_3(P.AEAD, p.tls_1_3.client_key, p.tls_1_3.client_iv, &session.write_seq, &payload, out);
            },
        };

        session.rotateKeys();

        return .{ .text_len = result.len };
    }
};
