export fn sum(a: [*]const f64, n: usize) f64 {
    var s: f64 = 0;
    var i: usize = 0;
    while (i < n) : (i += 1) s += a[i] / @as(f64, @floatFromInt(i + 1));
    return s;
}
