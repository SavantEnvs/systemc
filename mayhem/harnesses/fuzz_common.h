// Shared setup for the SystemC datatype harnesses.
//
// SystemC reports misuse through sc_report_handler: SC_ERROR throws sc_core::sc_report (the
// harnesses catch it: an error report is the library rejecting the input), SC_FATAL and a failed
// sc_assert abort (those stay crashes). Warnings/infos are silenced so the fuzzer's stderr stays
// readable. These actions are set once in LLVMFuzzerInitialize and never changed by an input.
#pragma once
#ifndef SC_INCLUDE_FX
#define SC_INCLUDE_FX
#endif
#include <systemc>
#include <cstdint>
#include <cstddef>
#include <string>
#include <fuzzer/FuzzedDataProvider.h>

int sc_main(int, char**) { return 0; }  // libsystemc's main() is not used; libFuzzer owns main.

static volatile size_t g_sink;
static inline void sink(const std::string& s) { g_sink += s.size() + (s.empty() ? 0 : (unsigned char)s[0]); }

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  using namespace sc_core;
  sc_report_handler::set_actions(SC_INFO, SC_DO_NOTHING);
  sc_report_handler::set_actions(SC_WARNING, SC_DO_NOTHING);
  sc_report_handler::set_actions(SC_ERROR, SC_THROW);
  return 0;
}
