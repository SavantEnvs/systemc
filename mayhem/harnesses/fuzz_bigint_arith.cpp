// sc_signed / sc_unsigned / sc_bigint<W> / sc_biguint<W> arbitrary-width arithmetic and shifts.
// Reaches vector_shift_left (sc_vector_utils.h) through operator<< / <<= with independently
// chosen operand width, result width and shift amount.
#include "fuzz_common.h"
using namespace sc_dt;

template <class T> static void fill(T& v, int w, FuzzedDataProvider& p) {
  for (int i = 0; i < w; ++i) v[i] = p.ConsumeBool();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider p(data, size);
  const int wa = p.ConsumeIntegralInRange<int>(1, 1024);
  const int wb = p.ConsumeIntegralInRange<int>(1, 1024);
  const int wr = p.ConsumeIntegralInRange<int>(1, 2048);
  const int n = p.ConsumeIntegralInRange<int>(0, 1100);
  const int ops = p.ConsumeIntegral<uint8_t>();
  try {
    sc_signed a(wa); sc_unsigned b(wb);
    fill(a, wa, p); fill(b, wb, p);
    sc_signed r(wr); sc_unsigned u(wr);
    r = a << n; sink(r.to_string(SC_HEX));
    u = b << n; sink(u.to_string(SC_HEX));
    sc_signed c(a); c <<= n; sink(c.to_string(SC_BIN));
    sc_unsigned d(b); d <<= n; sink(d.to_string(SC_BIN));
    r = a >> n; u = b >> n; sink(r.to_string()); sink(u.to_string());
    if (ops & 1) { r = a * b; sink(r.to_string(SC_HEX)); u = b * b; sink(u.to_string()); }
    if (ops & 2) { r = a + b; u = b - a; sink(r.to_string()); sink(u.to_string()); }
    if ((ops & 4) && !b.iszero()) { r = a / b; sink(r.to_string()); r = a % b; sink(r.to_string()); }
    if ((ops & 8) && !a.iszero()) { u = b / a; sink(u.to_string()); u = b % a; sink(u.to_string()); }
    if (ops & 16) { r = a & b; u = a | b; sink(r.to_string()); sink(u.to_string()); r = a ^ b; sink(r.to_string()); r = ~a; r = -a; sink(r.to_string()); }
    if (ops & 32) { g_sink += (a < b) + (a == b) + (b <= a) + (a != b); }
    if (ops & 64) {
      sc_bigint<65> x; sc_biguint<128> y; sc_bigint<200> z; sc_biguint<64> s;
      fill(x, 65, p); fill(y, 128, p); fill(z, 200, p);
      int m = p.ConsumeIntegralInRange<int>(0, 260);
      z = x << m; sink(z.to_string(SC_HEX));
      y = x << m; sink(y.to_string(SC_HEX));
      x <<= m; sink(x.to_string()); z <<= m; sink(z.to_string());
      s = y >> m; sink(s.to_string());
      z = x * y; sink(z.to_string()); if (!x.iszero()) { y = y / x; sink(y.to_string()); }
    }
    if (ops & 128) {
      int hi = p.ConsumeIntegralInRange<int>(0, wa - 1), lo = p.ConsumeIntegralInRange<int>(0, wa - 1);
      sink(a.range(hi, lo).to_string());
      u = (a.range(hi, lo), b); sink(u.to_string());
    }
  } catch (const sc_core::sc_report&) {
  }
  return 0;
}
