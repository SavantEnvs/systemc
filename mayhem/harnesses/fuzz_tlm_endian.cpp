// TLM-2 endianness helpers (tlm_endian_conv.h) over a fuzzer-shaped tlm_generic_payload.
// Each conversion family is only called with transactions inside the limits that header
// documents for it (power-of-2 bus/data widths; per-family length/streaming/byte-enable rules).
#include "fuzz_common.h"
#include <tlm>
#include <vector>
using namespace tlm;

template <class DW>
static void run(FuzzedDataProvider& p, unsigned bus) {
  const unsigned dw = sizeof(DW);
  if (dw > bus) return;  // data word wider than the bus word is outside every family's contract
  const int family = p.ConsumeIntegralInRange<int>(0, 3);
  const bool is_read = p.ConsumeBool();
  uint64_t addr = p.ConsumeIntegralInRange<uint64_t>(0, 4095);
  unsigned len, sw;
  bool use_be = p.ConsumeBool();
  unsigned be_len;
  if (family == 0) {
    // generic: length an integer number of streaming widths, streaming width an integer number of words
    sw = dw * p.ConsumeIntegralInRange<unsigned>(1, 16);
    len = sw * p.ConsumeIntegralInRange<unsigned>(1, 8);
    be_len = p.ConsumeIntegralInRange<unsigned>(1, len);
  } else {
    // word/aligned/single: no streaming width, byte-enable length == data length, word-granular enables
    if (family == 1) {
      len = dw * p.ConsumeIntegralInRange<unsigned>(1, 64);
    } else if (family == 2) {
      len = bus * p.ConsumeIntegralInRange<unsigned>(1, 16);
      addr &= ~uint64_t(bus - 1);
    } else {
      len = dw;  // a single word that does not cross a bus word
      addr &= ~uint64_t(dw - 1);
    }
    sw = len;
    be_len = len;
  }
  std::vector<unsigned char> buf(len), be(be_len);
  for (auto& c : buf) c = p.ConsumeIntegral<uint8_t>();
  if (family == 0) {
    for (auto& c : be) c = p.ConsumeBool() ? TLM_BYTE_ENABLED : TLM_BYTE_DISABLED;
  } else {
    for (unsigned w = 0; w < be_len; w += dw) {
      unsigned char v = p.ConsumeBool() ? TLM_BYTE_ENABLED : TLM_BYTE_DISABLED;
      for (unsigned k = 0; k < dw; ++k) be[w + k] = v;
    }
  }
  tlm_generic_payload txn;
  txn.set_command(is_read ? TLM_READ_COMMAND : TLM_WRITE_COMMAND);
  txn.set_address(addr);
  txn.set_data_ptr(buf.data());
  txn.set_data_length(len);
  txn.set_streaming_width(sw);
  if (use_be) { txn.set_byte_enable_ptr(be.data()); txn.set_byte_enable_length(be_len); }
  switch (family) {
    case 0: tlm_to_hostendian_generic<DW>(&txn, bus); break;
    case 1: tlm_to_hostendian_word<DW>(&txn, bus); break;
    case 2: tlm_to_hostendian_aligned<DW>(&txn, bus); break;
    default: tlm_to_hostendian_single<DW>(&txn, bus); break;
  }
  // the target side: touch the converted buffer (read fills it, write consumes it)
  unsigned char* d = txn.get_data_ptr();
  for (unsigned k = 0; k < txn.get_data_length(); ++k) {
    if (is_read) d[k] = static_cast<unsigned char>(k * 7 + 1); else g_sink += d[k];
  }
  txn.set_response_status(TLM_OK_RESPONSE);
  tlm_from_hostendian(&txn);
  for (unsigned char c : buf) g_sink += c;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider p(data, size);
  const unsigned bus = 1u << p.ConsumeIntegralInRange<int>(0, 6);  // 1..64 bytes
  try {
    switch (p.ConsumeIntegralInRange<int>(0, 3)) {
      case 0: run<uint8_t>(p, bus); break;
      case 1: run<uint16_t>(p, bus); break;
      case 2: run<uint32_t>(p, bus); break;
      default: run<uint64_t>(p, bus); break;
    }
  } catch (const sc_core::sc_report&) {
  }
  return 0;
}
