const builtin = @import("builtin");
const expect = @import("std").testing.expect;

test "@export enum value" {
    if (builtin.zig_backend == .stage2_arm) return error.SkipZigTest;
    if (builtin.cpu.arch.isSpirv()) return error.SkipZigTest;

    const S = struct {
        const E = enum(c_int) { one, two };
        const e: E = .two;
        comptime {
            @export(&e, .{ .name = "e" });
        }
    };
    try expect(S.e == .two);
}

test "@export using namespace access" {
    if (builtin.zig_backend == .stage2_arm) return error.SkipZigTest;
    if (builtin.cpu.arch.isSpirv()) return error.SkipZigTest;

    const S = struct {
        const Inner = struct {
            const x: u32 = 5;
        };
        comptime {
            @export(&Inner.x, .{ .name = "foo", .linkage = .strong });
        }
    };

    _ = S.Inner.x;
}

test "@export comptime-known value" {
    if (builtin.zig_backend == .stage2_arm) return error.SkipZigTest;
    if (builtin.zig_backend == .stage2_c) return error.SkipZigTest;
    if (builtin.cpu.arch.isSpirv()) return error.SkipZigTest;

    const x: u32 = 10;
    @export(&x, .{ .name = "exporting_comptime_known_value_foo" });
    const S = struct {
        extern const exporting_comptime_known_value_foo: u32;
    };
    try expect(S.exporting_comptime_known_value_foo == 10);
}

test "@export bitpack struct" {
    if (builtin.zig_backend == .stage2_c) return error.SkipZigTest;

    const P = bitpack struct(u32) { x: u32 };
    const p = P{ .x = 234 };
    comptime {
        @export(&p, .{ .name = "@export bitpack struct" });
    }
}
