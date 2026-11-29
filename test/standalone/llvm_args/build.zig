const std = @import("std");

pub const supports_skip_non_native = true;

pub fn build(b: *std.Build) void {
    const skip_non_native = b.option(bool, "skip_non_native", "Skip non-native targets") orelse false;

    const test_step = b.step("test", "Test it");
    b.default_step = test_step;

    // The C backend supports every target, so this check runs natively on any host.
    const no_llvm = b.addSystemCommand(&.{ b.graph.zig_exe, "build-obj", "-fno-llvm", "-ofmt=c", "-fno-emit-bin", "--unsupported-llvm-option", "--x86-asm-syntax=att" });
    no_llvm.addFileArg(b.path("main.zig"));
    no_llvm.setName("zig build-obj error message for --unsupported-llvm-option without LLVM");
    no_llvm.expectExitCode(1);
    no_llvm.expectStdErrEqual("error: --unsupported-llvm-option requires Zig code compiled with the LLVM backend (-fllvm)\n");
    no_llvm.expectStdOutEqual("");
    test_step.dependOn(&no_llvm.step);

    const target = if (b.graph.host.result.cpu.arch == .x86_64)
        b.graph.host
    else
        b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .freestanding });
    if (skip_non_native and !std.zig.target.isNative(&target.query, &target.result, &b.graph.host.result)) return;

    // `-femit-asm` selects Intel syntax; options from `unsupported_llvm_args` reach LLVM after it.
    // The two steps differ only in the option, so each must get its own cached assembly.
    const att = addObj(b, target, &.{"--x86-asm-syntax=att"});
    test_step.dependOn(&b.addCheckFile(att.getEmittedAsm(), .{ .expected_matches = &.{".att_syntax"} }).step);

    const intel = addObj(b, target, &.{});
    test_step.dependOn(&b.addCheckFile(intel.getEmittedAsm(), .{ .expected_matches = &.{".intel_syntax noprefix"} }).step);
}

fn addObj(b: *std.Build, target: std.Build.ResolvedTarget, llvm_args: []const []const u8) *std.Build.Step.Compile {
    const obj = b.addObject(.{
        .name = "main",
        .root_module = b.createModule(.{
            .root_source_file = b.path("main.zig"),
            .target = target,
            .optimize = .fast,
        }),
        .use_llvm = true,
    });
    obj.unsupported_llvm_args = llvm_args;
    return obj;
}
