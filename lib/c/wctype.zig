const builtin = @import("builtin");

const std = @import("std");
const wint_t = std.c.wint_t;

const symbol = @import("../c.zig").symbol;

comptime {
    if (builtin.target.isMuslLibC()) {
        symbol(&iswalnum, "iswalnum");
        symbol(&iswblank, "iswblank");
        symbol(&iswdigit, "iswdigit");

        symbol(&__iswalnum_l, "__iswalnum_l");
        symbol(&__iswblank_l, "__iswblank_l");
        symbol(&__iswdigit_l, "__iswdigit_l");

        symbol(&__iswalnum_l, "iswalnum_l");
        symbol(&__iswblank_l, "iswblank_l");
        symbol(&__iswdigit_l, "iswdigit_l");
    }
}

fn iswalnum(wc: wint_t) callconv(.c) c_int {
    const c = std.math.cast(u8, wc) orelse return 0;
    return @intFromBool(std.ascii.isAlphanumeric(c));
}

fn __iswalnum_l(wc: wint_t, locale: *anyopaque) callconv(.c) c_int {
    _ = locale;
    return iswalnum(wc);
}

fn iswblank(wc: wint_t) callconv(.c) c_int {
    const c = std.math.cast(u8, wc) orelse return 0;
    return std.c.isblank(c);
}

fn __iswblank_l(wc: wint_t, locale: *anyopaque) callconv(.c) c_int {
    _ = locale;
    return iswblank(wc);
}

fn iswdigit(wc: wint_t) callconv(.c) c_int {
    const c = std.math.cast(u8, wc) orelse return 0;
    return @intFromBool(std.ascii.isDigit(c));
}

fn __iswdigit_l(wc: wint_t, locale: *anyopaque) callconv(.c) c_int {
    _ = locale;
    return iswdigit(wc);
}
