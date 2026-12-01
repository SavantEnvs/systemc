// Bit/logic vectors: sc_lv_base/sc_bv_base from strings (assign_from_string, convert_to_bin) and
// the proxy operations (range incl. reversed, concat, shifts, rotates, reductions, bitwise).
#include "fuzz_common.h"
using namespace sc_dt;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider p(data, size);
  const int len = p.ConsumeIntegralInRange<int>(1, 512);
  const int i = p.ConsumeIntegralInRange<int>(0, len - 1);
  const int j = p.ConsumeIntegralInRange<int>(0, len - 1);
  const int n = p.ConsumeIntegralInRange<int>(0, len);
  const std::string s1 = p.ConsumeRandomLengthString(600);
  const std::string s2 = p.ConsumeRemainingBytesAsString();
  try {
    sc_lv_base l(s1.c_str());
    sink(l.to_string());
    sc_bv_base v(len); v = s2.c_str(); sink(v.to_string());
    sc_lv_base m(len); m = s1.c_str(); sink(m.to_string(SC_HEX));
    sink(m.range(i, j).to_string()); sink(v.range(j, i).to_string());
    m.range(i, j) = v.range(j, i); sink(m.to_string());
    sc_lv_base cat = (m, v); sink(cat.to_string());
    sc_lv_base sh(m); sh <<= n; sink(sh.to_string()); sh = m >> n; sink(sh.to_string());
    sh = m; sh.lrotate(n); sink(sh.to_string()); sh.rrotate(i); sink(sh.to_string());
    g_sink += m.and_reduce() + m.or_reduce() + v.xor_reduce();
    sc_lv_base x(len); x = m & v; sink(x.to_string()); x = m | v; x ^= v; x = ~x; sink(x.to_string());
    x = m & s2.c_str(); sink(x.to_string());
    g_sink += static_cast<size_t>(m == v) + static_cast<uint64_t>(v.to_int64()) + (m.is_01() ? m.to_uint64() : 0);
    sc_signed sg(len); sg = v; sink(sg.to_string());
    sc_unsigned us(len); if (m.is_01()) { us = m; sink(us.to_string(SC_HEX)); }
    sc_bv_base r(len); r.reverse(); r = v; r.reverse(); sink(r.to_string());
  } catch (const sc_core::sc_report&) {
  }
  return 0;
}
