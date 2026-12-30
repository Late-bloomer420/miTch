// Offline miTch research harness. Not part of either production client.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <stdexcept>
#include <vector>

#include "circuits/mdoc/mdoc_zk.h"
#include "util/log.h"

namespace {
constexpr char kSystem[] = "longfellow-libzk-v1";
constexpr char kCircuit[] =
    "8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121";
constexpr char kDocType[] = "eu.europa.ec.av.1";
constexpr char kNamespace[] = "eu.europa.ec.av.1";
constexpr char kNow[] = "2026-12-13T21:00:00Z";

std::vector<uint8_t> Read(const char* path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) throw std::runtime_error("missing local input file");
  std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), {});
  if (bytes.empty()) throw std::runtime_error("empty local input file");
  return bytes;
}

bool Write(const char* path, const uint8_t* bytes, size_t size) {
  std::ofstream out(path, std::ios::binary);
  out.write(reinterpret_cast<const char*>(bytes), size);
  out.close();
  return bool(out);
}
}  // namespace

int main(int argc, char* argv[]) {
  // Lets run.sh locate the circuit file without repeating the pinned id.
  if (argc == 2 && std::string(argv[1]) == "circuit-id") {
    std::cout << kCircuit << '\n';
    return 0;
  }
  // argv: mode circuit transcript issuer-coordinates age-bool proof [device-response]
  if (argc != 7 && argc != 8) return 2;
  const std::string mode(argv[1]);
  const std::string statement(argv[5]);
  if ((mode != "prove" && mode != "verify") ||
      (mode == "prove") != (argc == 8) ||
      (statement != "true" && statement != "false")) return 2;
  // Do not log proofs, device responses, or crypto input data.
  proofs::set_log_level(proofs::ERROR);
  try {
    auto circuit = Read(argv[2]);
    auto transcript = Read(argv[3]);
    std::ifstream key(argv[4]);
    std::string x, y;
    if (!(key >> x >> y)) return 2;
    const auto* spec = find_zk_spec(kSystem, kCircuit);
    if (!spec) return 2;
    RequestedAttribute attr{};
    const char* name = "age_over_18";
    attr.namespace_len = std::strlen(kNamespace);
    attr.id_len = std::strlen(name);
    attr.cbor_value_len = 1;
    std::memcpy(attr.namespace_id, kNamespace, attr.namespace_len);
    std::memcpy(attr.id, name, attr.id_len);
    attr.cbor_value[0] = statement == "true" ? 0xf5 : 0xf4;
    if (mode == "prove") {
      const auto mdoc = Read(argv[7]);
      uint8_t* proof = nullptr;
      size_t size = 0;
      const auto rc = run_mdoc_prover(circuit.data(), circuit.size(), mdoc.data(),
          mdoc.size(), x.c_str(), y.c_str(), transcript.data(), transcript.size(),
          &attr, 1, kNow, &proof, &size, spec);
      const bool saved = rc == MDOC_PROVER_SUCCESS && proof && size &&
          Write(argv[6], proof, size);
      std::free(proof);
      std::cout << "prove code=" << rc << " bytes=" << size << '\n';
      return saved ? 0 : 1;
    }
    const auto proof = Read(argv[6]);
    const auto rc = run_mdoc_verifier(circuit.data(), circuit.size(), x.c_str(),
        y.c_str(), transcript.data(), transcript.size(), &attr, 1, kNow,
        proof.data(), proof.size(), kDocType, spec);
    std::cout << "verify code=" << rc << '\n';
    if (rc == MDOC_VERIFIER_SUCCESS) return 0;
    // Only a failed proof check is a rejection; parse and input errors are not.
    return rc == MDOC_VERIFIER_GENERAL_FAILURE ? 1 : 2;
  } catch (const std::exception&) {
    std::cerr << "invalid local input or I/O failure\n";
    return 2;
  }
}
