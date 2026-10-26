const std = @import("std");
const expect = std.testing.expect;
const expectEqualSlices = std.testing.expectEqualSlices;
const expectEqualStrings = std.testing.expectEqualStrings;
const mem = std.mem;
const builtin = @import("builtin");

// can't really run this test but we can make sure it has no compile error
// and generates code
const vram = @as([*]volatile u8, @ptrFromInt(0x20000000))[0..0x8000];
export fn writeToVRam() void {
    if (builtin.zig_backend == .stage2_riscv64) return;

    vram[0] = 'X';
}

const BitpackStruct = bitpack struct {
    a: u8,
    b: u8,
};
const BitpackUnion = bitpack union {
    a: bitpack struct(u32) {
        a: u8,
        b: u24 = 0,
    },
    b: u32,
};

test "bitpack struct, enum, union parameters in extern function" {
    if (builtin.zig_backend == .stage2_sparc64) return error.SkipZigTest; // TODO

    testBitpackStuff(&(BitpackStruct{
        .a = 1,
        .b = 2,
    }), &(BitpackUnion{ .a = .{ .a = 1 } }));
}

export fn testBitpackStuff(a: *const BitpackStruct, b: *const BitpackUnion) void {
    if (false) {
        a;
        b;
    }
}

test "export function alias" {
    if (builtin.cpu.arch.isSpirv()) return error.SkipZigTest;

    _ = struct {
        fn foo_internal() callconv(.c) u32 {
            return 123;
        }
        export const foo_exported = foo_internal;
    };
    const Import = struct {
        extern fn foo_exported() u32;
    };
    try expect(Import.foo_exported() == 123);
}

test "export extern struct containing optional pointer" {
    _ = struct {
        export const extern_struct_optional_ptr = blk: {
            var ret: extern struct {
                field: ?*u8 = null,
            } = undefined;
            @as(*usize, @ptrCast(&ret)).* = 0;
            break :blk ret;
        };
    };
}

test "export u8 from array of error unions" {
    _ = struct {
        const aminoacids: [1]error{I}!u8 = @splat(error.I);
        export const val_from_error_unions: u8 = aminoacids[0] catch 1;
    };
}
