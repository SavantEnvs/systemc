// operator>>(std::istream&, T) / scan() for the datatypes and their proxies.
#include "fuzz_common.h"
#include <sstream>
using namespace sc_dt;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::istringstream is(std::string(reinterpret_cast<const char*>(data), size));
  std::ostringstream os;
  try { sc_int<33> a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_uint<17> a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_biguint<200> a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_bigint<77> a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_lv<9> a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_bv<40> a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_logic a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_fixed<20, 8> a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_ufixed<70, -3, SC_RND, SC_SAT> a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_fxval a; is >> a; os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_int<40> a; is >> a.range(30, 5); os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_biguint<90> a; is >> a.range(80, 3); os << a << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_uint<12> a; sc_uint<20> b; is >> (a, b); os << a << b << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_bigint<70> a; sc_biguint<30> b; is >> (a, b); os << a << b << ' '; } catch (const sc_core::sc_report&) {}
  try { sc_lv<16> a; sc_bv<8> b; std::string t; is >> t; (a, b) = t.c_str(); os << a << b; } catch (const sc_core::sc_report&) {}
  sink(os.str());
  return 0;
}
