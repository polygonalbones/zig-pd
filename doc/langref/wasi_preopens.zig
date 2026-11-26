const std = @import("std");

pub fn main(init: std.process.Init) void {
    for (init.preopens.map.keys(), init.preopens.map.values()) |preopen, fd| {
        std.log.info("{d}: {s}", .{ fd, preopen });
    }
}

// exe=succeed
// target=wasm32-wasi
