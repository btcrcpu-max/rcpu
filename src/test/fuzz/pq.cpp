// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/pq_script.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <cstdint>
#include <string>
#include <vector>

FUZZ_TARGET(pq_script)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    const CScript script{ConsumeScript(fuzzed_data_provider)};
    (void)pq::IsPQWitnessScript(script);

    CScriptWitness witness;
    const size_t items{fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, 100)};
    for (size_t i{0}; i < items; ++i) {
        const std::string item{fuzzed_data_provider.ConsumeRandomLengthString(80)};
        witness.stack.emplace_back(item.begin(), item.end());
    }
    (void)witness;
}
