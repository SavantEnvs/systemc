// Fixed-point: sc_fxval/sc_fxval_fast/sc_fix/sc_ufix from strings (scfx_rep::from_string),
// arithmetic, quantization/overflow casts and to_string(numrep, fmt).
#include "fuzz_common.h"
using namespace sc_dt;

static const sc_numrep kReps[] = {SC_DEC, SC_BIN, SC_BIN_US, SC_BIN_SM, SC_OCT, SC_HEX, SC_HEX_SM, SC_CSD};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider p(data, size);
  const int wl = p.ConsumeIntegralInRange<int>(1, 256);
  const int iwl = p.ConsumeIntegralInRange<int>(-64, 256);
  const sc_q_mode q = static_cast<sc_q_mode>(p.ConsumeIntegralInRange<int>(SC_RND, SC_TRN_ZERO));
  const sc_o_mode o = static_cast<sc_o_mode>(p.ConsumeIntegralInRange<int>(SC_SAT, SC_WRAP_SM));
  const int nbits = p.ConsumeIntegralInRange<int>(0, wl);
  const int sh = p.ConsumeIntegralInRange<int>(0, 128);
  const sc_numrep rep = kReps[p.ConsumeIntegralInRange<size_t>(0, sizeof kReps / sizeof kReps[0] - 1)];
  const sc_fmt fmt = p.ConsumeBool() ? SC_F : SC_E;
  const std::string s1 = p.ConsumeRandomLengthString(200);
  const std::string s2 = p.ConsumeRemainingBytesAsString();
  try {
    sc_fxval a(s1.c_str()), b(s2.c_str());
    sink(a.to_string(rep, fmt)); sink(b.to_string());
    sc_fxval c = a + b; sink(c.to_string(rep, fmt));
    c = a * b; sink(c.to_string(rep, fmt));
    c = a - b; sink(c.to_string());
    if (b != 0) { c = a / b; sink(c.to_string(rep, fmt)); }
    c = a << sh; sink(c.to_string()); c = a >> sh; sink(c.to_string(rep, fmt));
    g_sink += (a < b) + (a == b);
    sc_fxtype_params prm(wl, iwl, q, o, nbits);
    sc_fix f(prm); f = a; sink(f.to_string(rep, fmt));
    sc_ufix uf(prm); uf = b; sink(uf.to_string(rep, fmt));
    f = f * uf; sink(f.to_string());
    f += b; uf -= a; sink(f.to_string(rep)); sink(uf.to_string(rep));
    const int i = sh % wl, j = (sh / 2) % wl;
    g_sink += static_cast<bool>(f[i]);
    sink(f.range(i, j).to_string()); sink(uf.range(j, i).to_string(SC_HEX));
    g_sink += static_cast<size_t>(f.to_double() != 0) + f.to_int();
    sc_fxval_fast fa(s1.c_str()), fb(s2.c_str());
    sc_fxval_fast fc = fa * fb + fa; sink(fc.to_string(rep, fmt));
    sc_fix_fast ff(prm); ff = fc; sink(ff.to_string(rep, fmt));
  } catch (const sc_core::sc_report&) {
  }
  return 0;
}
