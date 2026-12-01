// sc_core::sc_time::from_string / sc_time(string_view) / sc_time(double, unit) / to_string.
#include "fuzz_common.h"
#include <cstring>
using namespace sc_core;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string s(reinterpret_cast<const char*>(data), size);
  try { sc_time t = sc_time::from_string(s); sink(t.to_string()); sc_time_tuple tt(t); sink(tt.to_string()); g_sink += tt.value(); } catch (const sc_report&) {}
  try { sc_time t(s); sink((t + t).to_string()); g_sink += static_cast<size_t>(t.to_seconds() > 1.0); } catch (const sc_report&) {}
  if (size >= 9) {
    // sc_time(double, unit) takes a non-negative, finite magnitude (IEEE 1666 §5.11.3: sc_time is unsigned)
    uint32_t m; std::memcpy(&m, data, sizeof m);
    double v = static_cast<double>(m % 1000000u) / (1.0 + data[4]);  // < 1e6 of any unit: representable at the default 1 ps resolution
    try { sc_time t(v, static_cast<sc_time_unit>(data[8] % 6)); sink(t.to_string()); sink((t * 3.5).to_string()); } catch (const sc_report&) {}
  }
  return 0;
}
