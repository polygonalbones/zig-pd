const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const io = init.io;
    const cwd = std.Io.Dir.cwd();
    const a = try cwd.readFileAlloc(io, args[1], init.arena.allocator(), .limited(64 * 1024 * 1024));
    const b = try cwd.readFileAlloc(io, args[2], init.arena.allocator(), .limited(64 * 1024 * 1024));
    if (!std.mem.eql(u8, a, b)) {
        std.debug.print("{s} and {s} differ\n", .{ args[1], args[2] });
        return error.FilesDiffer;
    }
}
