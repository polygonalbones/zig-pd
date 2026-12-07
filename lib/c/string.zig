const builtin = @import("builtin");
const std = @import("std");
const symbol = @import("../c.zig").symbol;
const c = std.c;

comptime {
    symbol(&strndup, "strndup");

    if (builtin.target.isMuslLibC()) {
        // memcpy implemented in compiler_rt
        // memmove implemented in compiler_rt
        // memset implemented in compiler_rt
        // memcmp implemented in compiler_rt
        symbol(&memchr, "memchr");
        symbol(&strcpy, "strcpy");
        symbol(&strncpy, "strncpy");
        symbol(&strcat, "strcat");
        symbol(&strncat, "strncat");
        symbol(&strcmp, "strcmp");
        symbol(&strncmp, "strncmp");
        symbol(&strcoll, "strcoll");
        symbol(&strxfrm, "strxfrm");
        symbol(&strchr, "strchr");
        symbol(&strrchr, "strrchr");
        symbol(&strcspn, "strcspn");
        symbol(&strspn, "strspn");
        symbol(&strpbrk, "strpbrk");
        symbol(&strstr, "strstr");
        symbol(&strtok, "strtok");
        symbol(&strdup, "strdup");
        // strlen is in compiler_rt

        symbol(&strtok_r, "strtok_r");
        symbol(&stpcpy, "stpcpy");
        symbol(&stpncpy, "stpncpy");
        symbol(&strnlen, "strnlen");
        symbol(&memmem, "memmem");

        symbol(&memccpy, "memccpy");

        symbol(&strsep, "strsep");
        symbol(&strlcat, "strlcat");
        symbol(&strlcpy, "strlcpy");
        symbol(&explicit_bzero, "explicit_bzero");

        symbol(&strchrnul, "strchrnul");
        symbol(&strcasestr, "strcasestr");
        symbol(&memrchr, "memrchr");
        symbol(&mempcpy, "mempcpy");

        symbol(&__strcoll_l, "__strcoll_l");
        symbol(&__strxfrm_l, "__strxfrm_l");
        symbol(&__strcoll_l, "strcoll_l");
        symbol(&__strxfrm_l, "strxfrm_l");

        // These symbols are not in the public ABI of musl. However it depends on these exports internally.
        symbol(&stpcpy, "__stpcpy");
        symbol(&stpncpy, "__stpncpy");
        symbol(&strchrnul, "__strchrnul");
        symbol(&memrchr, "__memrchr");
    }

    if (builtin.target.isMinGW()) {
        symbol(&strnlen, "strnlen");
        symbol(&mempcpy, "mempcpy");
        symbol(&strtok_r, "strtok_r");
    }
}

fn memchr(ptr: *const anyopaque, value: c_int, len: usize) callconv(.c) ?*anyopaque {
    const b: u8 = @truncate(@as(c_uint, @bitCast(value)));
    const bytes: [*]const u8 = @ptrCast(ptr);
    for (0..len) |i| {
        if (bytes[i] == b) return @constCast(&bytes[i]);
    }
    return null;
}

fn strcpy(noalias dst: [*]c_char, noalias src: [*:0]const c_char) callconv(.c) [*]c_char {
    _ = stpcpy(dst, src);
    return dst;
}

fn strncpy(noalias dst: [*]c_char, noalias src: [*:0]const c_char, max: usize) callconv(.c) [*]c_char {
    _ = stpncpy(dst, src, max);
    return dst;
}

fn strcat(noalias dst: [*:0]c_char, noalias src: [*:0]const c_char) callconv(.c) [*:0]c_char {
    return strncat(dst, src, std.math.maxInt(usize));
}

fn strncat(noalias dst: [*:0]c_char, noalias src: [*:0]const c_char, max: usize) callconv(.c) [*:0]c_char {
    const dst_len = std.mem.len(@as([*:0]u8, @ptrCast(dst)));
    const src_len = strnlen(src, max);

    @memcpy(dst[dst_len..][0..src_len], src[0..src_len]);
    dst[dst_len + src_len] = 0;
    return dst[0..(dst_len + src_len) :0].ptr;
}

fn strcmp(a: [*:0]const c_char, b: [*:0]const c_char) callconv(.c) c_int {
    return strncmp(a, b, std.math.maxInt(usize));
}

fn strncmp(a: [*:0]const c_char, b: [*:0]const c_char, max: usize) callconv(.c) c_int {
    return switch (std.mem.boundedOrderZ(u8, @ptrCast(a), @ptrCast(b), max)) {
        .eq => 0,
        .gt => 1,
        .lt => -1,
    };
}

fn strcoll(a: [*:0]const c_char, b: [*:0]const c_char) callconv(.c) c_int {
    return strcmp(a, b);
}

fn __strcoll_l(a: [*:0]const c_char, b: [*:0]const c_char, locale: *anyopaque) callconv(.c) c_int {
    _ = locale;
    return strcoll(a, b);
}

// NOTE: If 'max' is 0, 'dst' is allowed to be a null pointer
fn strxfrm(noalias dst: ?[*]c_char, noalias src: [*:0]const c_char, max: usize) callconv(.c) usize {
    const src_len = std.mem.len(@as([*:0]const u8, @ptrCast(src)));
    if (src_len < max) @memcpy(dst.?[0 .. src_len + 1], src[0 .. src_len + 1]);
    return src_len;
}

fn __strxfrm_l(noalias dst: ?[*]c_char, noalias src: [*:0]const c_char, max: usize, locale: *anyopaque) callconv(.c) usize {
    _ = locale;
    return strxfrm(dst, src, max);
}

fn strchr(str: [*:0]const c_char, value: c_int) callconv(.c) ?[*:0]c_char {
    var str_u8: [*:0]const u8 = @ptrCast(str);
    if (value == 0) return std.mem.len(str_u8);

    const value_u8: u8 = @truncate(@as(c_uint, @bitCast(value)));

    while (str_u8[0] != 0 and str_u8[0] != value_u8) : (str_u8 = str_u8[1..]) {}
    return if (str_u8[0] == 0) null else str_u8;
}

fn strrchr(str: [*:0]const c_char, value: c_int) callconv(.c) ?[*:0]c_char {
    const str_u8: [*:0]const u8 = @ptrCast(str);
    // std.mem.len(str) + 1 to not special case '\0'
    return @constCast(str[std.mem.findScalarLast(u8, str_u8[0 .. std.mem.len(str_u8) + 1], @truncate(@as(c_uint, @bitCast(value)))) orelse return null ..]);
}

fn buildNeedleBitset(bytes: [*:0]const u8) std.bit_set.Array(usize, 256) {
    var bitset: std.bit_set.Array(usize, 256) = .empty;
    var p = bytes;
    while (p[0] != 0) : (p = p[1..]) {
        bitset.set(p[0]);
    }
    return bitset;
}

fn strcspn(dst: [*:0]const c_char, values: [*:0]const c_char) callconv(.c) usize {
    const dst_u8: [*:0]const u8 = @ptrCast(dst);
    const values_u8: [*:0]const u8 = @ptrCast(values);

    if (values_u8[0] == 0 or values_u8[1] == 0) return strchrnul(dst, values_u8[0]) - dst;

    const bitset = buildNeedleBitset(values_u8);

    var p = dst_u8;
    // TODO: investigate isSet taking the bitset by-value causes a copy of the bitset.
    // musl accesses the bitset by-pointer instead.
    while (p[0] != 0 and !bitset.isSet(p[0])) : (p = p[1..]) {}
    return p - dst_u8;
}

fn strspn(dst: [*:0]const c_char, values: [*:0]const c_char) callconv(.c) usize {
    const dst_u8: [*:0]const u8 = @ptrCast(dst);
    const values_u8: [*:0]const u8 = @ptrCast(values);

    if (values_u8[0] == 0) return 0;
    if (values_u8[1] == 0) {
        var p = dst_u8;
        // finds the repetition count of the first character in dst.
        // N.B. values_u8[0] can not be 0 here, therefore it won't count
        // the repetitions of the nul byte.
        while (p[0] == values_u8[0]) : (p = p[1..]) {}
        return p - dst_u8;
    }

    const bitset = buildNeedleBitset(values_u8);

    var p = dst_u8;
    // TODO: investigate isSet taking the bitset by-value causes a copy of the bitset.
    // musl accesses the bitset by-pointer instead.
    while (p[0] != 0 and bitset.isSet(p[0])) : (p = p[1..]) {}
    return p - dst_u8;
}

fn strpbrk(haystack: [*:0]const c_char, needle: [*:0]const c_char) callconv(.c) ?[*:0]c_char {
    const haystack_u8 = @as([*:0]const u8, @ptrCast(haystack))[strcspn(haystack, needle)..];
    return if (haystack_u8.* == 0) null else @ptrCast(@constCast(haystack_u8));
}

fn strstr(haystack: [*:0]const c_char, needle: [*:0]const c_char) callconv(.c) ?[*:0]c_char {
    const haystack_u8: [*:0]const u8 = @ptrCast(haystack);
    const needle_u8: [*:0]const u8 = @ptrCast(needle);
    const needle_len = std.mem.len(needle_u8);

    if (needle_len == 0)
        return @constCast(haystack);

    if (needle_len == 1) {
        var p = haystack_u8;
        while (p[0] != 0 and p[0] != needle_u8[0]) : (p = p[1..]) {}
        if (p[0] == 0) return null;
        return p;
    }

    var p = haystack_u8;
    while (p[0] != 0) {
        if (std.mem.boundedOrderZ(u8, p, needle_u8, needle_len) == .eq) return @ptrCast(@constCast(p));
        p = p[1..];
    }
    return null;
}

fn strtok(noalias maybe_str: ?[*:0]c_char, noalias values: [*:0]const c_char) callconv(.c) ?[*:0]c_char {
    const state = struct {
        var str: ?[*:0]c_char = null;
    };

    return strtok_r(maybe_str, values, &state.str);
}

fn strdup(str: [*:0]const c_char) callconv(.c) ?[*:0]c_char {
    const len = std.mem.len(str);
    const d_opaque = c.malloc(len + 1) orelse return null;
    const d: [*]c_char = @ptrCast(d_opaque);
    @memcpy(d[0 .. len + 1], str[0 .. len + 1]);
    return @ptrCast(d);
}

fn strndup(str: [*:0]const c_char, n: usize) callconv(.c) ?[*:0]c_char {
    const len = strnlen(str, n);
    const d_opaque = c.malloc(len + 1) orelse return null;
    const d: [*]c_char = @ptrCast(d_opaque);
    @memcpy(d[0..len], str[0..len]);
    d[len] = 0;
    return @ptrCast(d);
}

// strlen is in compiler_rt

fn strtok_r(noalias maybe_str: ?[*:0]c_char, noalias values: [*:0]const c_char, noalias state: *?[*:0]c_char) callconv(.c) ?[*:0]c_char {
    var str: [*:0]const u8 = if (maybe_str) |str|
        @ptrCast(str)
    else if (state.*) |state_str|
        @ptrCast(state_str)
    else
        return null;

    str += strspn(@ptrCast(str), values);
    if (str[0] == 0) {
        state.* = null;
        return null;
    }

    var next_state = str + strcspn(@ptrCast(str), values);
    if (next_state[0] != 0) {
        next_state[0] = 0;
        state.* = next_state[1..];
    } else {
        state.* = null;
    }
    return str;
}

fn stpcpy(noalias dst: [*]c_char, noalias src: [*:0]const c_char) callconv(.c) [*]c_char {
    const src_len = std.mem.len(@as([*:0]const u8, @ptrCast(src)));
    @memcpy(dst[0 .. src_len + 1], src[0 .. src_len + 1]);
    return dst + src_len;
}

fn stpncpy(noalias dst: [*]c_char, noalias src: [*:0]const c_char, max: usize) callconv(.c) [*]c_char {
    const src_len = strnlen(src, max);
    const copying_len = @min(max, src_len);
    @memcpy(dst[0..copying_len], src[0..copying_len]);
    @memset(dst[copying_len..][0 .. max - copying_len], 0x00);
    return dst + copying_len;
}

fn strnlen(str: [*:0]const c_char, max: usize) callconv(.c) usize {
    for (0..max) |i| {
        if (str[i] == 0) return i;
    }
    return max;
}

fn memmem(haystack: *const anyopaque, haystack_len: usize, needle: *const anyopaque, needle_len: usize) callconv(.c) ?*anyopaque {
    const haystack_bytes: [*:0]const u8 = @ptrCast(haystack);
    const needle_bytes: [*:0]const u8 = @ptrCast(needle);

    return @constCast(haystack_bytes[std.mem.find(u8, haystack_bytes[0..haystack_len], needle_bytes[0..needle_len]) orelse return null ..]);
}

fn strsep(maybe_str: *?[*:0]c_char, values: [*:0]const c_char) callconv(.c) ?[*]c_char {
    if (maybe_str.*) |str| {
        const index = strcspn(str, values);
        var end: ?[*:0]u8 = str + index;
        if (end[0] != 0) {
            end[0] = 0;
            end = end[1..];
        } else end = null;
        maybe_str.* = end;
        return str;
    }

    return null;
}

fn strlcat(dst: [*:0]c_char, src: [*:0]const c_char, dst_total_len: usize) callconv(.c) usize {
    const dst_len = strnlen(dst, dst_total_len);
    const src_bytes = std.mem.span(@as([*:0]const u8, @ptrCast(src)));

    if (dst_total_len == dst_len) return dst_len + src_bytes.len;

    const copying_len = @min(dst_total_len - (dst_len + 1), src_bytes.len);

    @memcpy(dst[dst_len..][0..copying_len], src[0..copying_len]);
    dst[dst_len + copying_len] = 0;
    return dst_len + src_bytes.len;
}

fn strlcpy(dst: [*]c_char, src: [*:0]const c_char, dst_total_len: usize) callconv(.c) usize {
    const src_bytes = std.mem.span(@as([*:0]const u8, @ptrCast(src)));
    if (dst_total_len != 0) {
        const copying_len = @min(src_bytes.len, dst_total_len - 1);
        @memcpy(dst[0..copying_len], src[0..copying_len]);
        dst[copying_len] = 0;
    }
    return src_bytes.len;
}

fn memccpy(noalias dst: *anyopaque, noalias src: *const anyopaque, value: c_int, len: usize) callconv(.c) *anyopaque {
    const dst_bytes: [*]u8 = @ptrCast(dst);
    const src_bytes: [*]const u8 = @ptrCast(src);
    const value_u8: u8 = @truncate(@as(c_uint, @bitCast(value)));
    const copying_len = std.mem.findScalar(u8, src_bytes[0..len], value_u8) orelse len;
    @memcpy(dst_bytes[0..copying_len], src_bytes[0..copying_len]);
    return dst_bytes + copying_len;
}

fn explicit_bzero(ptr: *anyopaque, len: usize) callconv(.c) void {
    const bytes: [*]u8 = @ptrCast(ptr);
    std.crypto.secureZero(u8, bytes[0..len]);
}

fn strchrnul(str: [*:0]const c_char, value: c_int) callconv(.c) [*:0]c_char {
    var str_u8: [*:0]const u8 = @ptrCast(str);
    if (value == 0) return std.mem.len(str_u8);

    const value_u8: u8 = @truncate(@as(c_uint, @bitCast(value)));

    while (str_u8[0] != 0 and str_u8[0] != value_u8) : (str_u8 = str_u8[1..]) {}
    return @ptrCast(str_u8);
}

fn strcasestr(haystack: [*:0]const c_char, needle: [*:0]const c_char) callconv(.c) ?[*:0]c_char {
    const haystack_u8: [*:0]const u8 = @ptrCast(haystack);
    const needle_u8: [*:0]const u8 = @ptrCast(needle);
    const needle_len = std.mem.len(needle_u8);

    if (needle_len == 0)
        return @constCast(haystack);

    if (needle_len == 1) {
        var p = haystack_u8;
        const lower_needle = std.ascii.toLower(needle_u8[0]);
        while (p[0] != 0 and std.ascii.toLower(p[0]) != lower_needle) : (p = p[1..]) {}
        if (p[0] == 0) return null;
        return p;
    }

    var p = haystack_u8;
    while (p[0] != 0) {
        if (std.ascii.boundedOrderIgnoreCaseZ(p, needle_u8, needle_len) == .eq) return @ptrCast(@constCast(p));
        p = p[1..];
    }
    return null;
}

fn memrchr(ptr: *const anyopaque, value: c_int, len: usize) callconv(.c) ?*anyopaque {
    const bytes: [*]const u8 = @ptrCast(ptr);
    return @constCast(bytes[std.mem.findScalarLast(u8, bytes[0..len], @truncate(@as(c_uint, @bitCast(value)))) orelse return null ..]);
}

fn mempcpy(noalias dst: *anyopaque, noalias src: *const anyopaque, len: usize) callconv(.c) *anyopaque {
    const dst_bytes: [*]u8 = @ptrCast(dst);
    const src_bytes: [*]const u8 = @ptrCast(src);
    @memcpy(dst_bytes[0..len], src_bytes[0..len]);
    return dst_bytes + len;
}
