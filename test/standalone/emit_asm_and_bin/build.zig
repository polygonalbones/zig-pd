const std = @import("std");

pub fn build(b: *std.Build) void {
    const test_step = b.step("test", "Test it");
    b.setDefaultStep(test_step);

    const main = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = b.graph.host,
        .optimize = b.standardOptimizeOption(.{}),
    }) });
    // TODO: actually check these two artifacts for correctness
    _ = main.getEmittedBin();
    _ = main.getEmittedAsm();

    test_step.dependOn(&b.addRunArtifact(main).step);

    // Asking for other outputs must not change the assembly or the optimized
    // LLVM IR. This optimized loop is rewritten by LLVM's strength reduction.
    const target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .linux,
        .cpu_model = .{ .explicit = &std.Target.x86.cpu.x86_64_v3 },
    });
    const with_bin = addLoop(b, target);
    _ = with_bin.getEmittedBin();
    const asm_only = addLoop(b, target);
    const ir_only = addLoop(b, target);
    const compare = b.addExecutable(.{ .name = "compare", .root_module = b.createModule(.{
        .root_source_file = b.path("compare.zig"),
        .target = b.graph.host,
    }) });

    const compare_asm = b.addRunArtifact(compare);
    compare_asm.addFileArg(with_bin.getEmittedAsm());
    compare_asm.addFileArg(asm_only.getEmittedAsm());
    test_step.dependOn(&compare_asm.step);

    const compare_ir = b.addRunArtifact(compare);
    compare_ir.addFileArg(with_bin.getEmittedLlvmIr());
    compare_ir.addFileArg(ir_only.getEmittedLlvmIr());
    test_step.dependOn(&compare_ir.step);
}

fn addLoop(b: *std.Build, target: std.Build.ResolvedTarget) *std.Build.Step.Compile {
    return b.addObject(.{
        .name = "loop",
        .root_module = b.createModule(.{
            .root_source_file = b.path("loop.zig"),
            .target = target,
            .optimize = .fast,
        }),
        .use_llvm = true,
    });
}
