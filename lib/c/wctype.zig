const builtin = @import("builtin");

const std = @import("std");
const wint_t = std.c.wint_t;

const symbol = @import("../c.zig").symbol;

comptime {
    if (builtin.target.isMuslLibC()) {
        symbol(&iswblank, "iswblank");

        symbol(&__iswblank_l, "__iswblank_l");

        symbol(&__iswblank_l, "iswblank_l");
    }
}

fn iswblank(wc: wint_t) callconv(.c) c_int {
    const c = std.math.cast(u8, wc) orelse return 0;
    return std.c.isblank(c);
}

fn __iswblank_l(wc: wint_t, locale: *anyopaque) callconv(.c) c_int {
    _ = locale;
    return iswblank(wc);
}
