// String -> integer parsers: sc_signed/sc_unsigned/sc_int/sc_uint/sc_bigint operator=(const char*)
// (vector_from_string, 0x/0b/0o/0d/0csd/sign-magnitude prefixes) and to_string(sc_numrep).
#include "fuzz_common.h"
using namespace sc_dt;

static const sc_numrep kReps[] = {SC_DEC, SC_BIN, SC_BIN_US, SC_BIN_SM, SC_OCT, SC_OCT_US,
                                  SC_OCT_SM, SC_HEX, SC_HEX_US, SC_HEX_SM, SC_CSD};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return -1;
  const int w = 1 + data[0] % 512 + (data[0] & 0x80 ? 512 : 0);
  const sc_numrep rep = kReps[data[1] % (sizeof kReps / sizeof kReps[0])];
  const bool prefix = data[1] & 0x80;
  const std::string s(reinterpret_cast<const char*>(data + 2), size - 2);
  const char* cs = s.c_str();
  try { sc_signed a(w); a = cs; sink(a.to_string(rep, prefix)); sink(a.to_string()); } catch (const sc_core::sc_report&) {}
  try { sc_unsigned u(w); u = cs; sink(u.to_string(rep, prefix)); } catch (const sc_core::sc_report&) {}
  try { sc_int<64> i; i = cs; sink(i.to_string(rep, prefix)); } catch (const sc_core::sc_report&) {}
  try { sc_uint<33> i; i = cs; sink(i.to_string(rep, prefix)); } catch (const sc_core::sc_report&) {}
  try { sc_int<7> i; i = cs; sink(i.to_string(rep, prefix)); } catch (const sc_core::sc_report&) {}
  try { sc_bigint<100> b; b = cs; sink(b.to_string(rep, prefix)); } catch (const sc_core::sc_report&) {}
  try { sc_biguint<31> b; b = cs; sink(b.to_string(rep, prefix)); } catch (const sc_core::sc_report&) {}
  return 0;
}
