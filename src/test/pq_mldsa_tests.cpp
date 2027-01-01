// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mldsa65/mldsa65.h>
#include <pq/pq_script.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <addresstype.h>
#include <chainparams.h>
#include <consensus/consensus.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>

#include <limits>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <utility>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pq_mldsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mldsa65_roundtrip_and_tamper)
{
    std::vector<unsigned char> pk(pq::MLDSA65_PUBKEY_SIZE);
    std::vector<unsigned char> sk(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk.data(), sk.data()), 0);

    const std::string message{"RCPU ML-DSA-65 integration test"};
    std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
    size_t signature_len{0};
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(
                            signature.data(), &signature_len,
                            reinterpret_cast<const uint8_t*>(message.data()), message.size(),
                            sk.data()),
                        0);
    BOOST_REQUIRE_EQUAL(signature_len, signature.size());

    const Span<const unsigned char> pk_span{pk.data(), pk.size()};
    const Span<const unsigned char> sig_span{signature.data(), signature.size()};
    const Span<const unsigned char> msg_span{reinterpret_cast<const unsigned char*>(message.data()), message.size()};
    const Span<const unsigned char> empty_context{};

    BOOST_CHECK(pq::VerifyMLDSA65(pk_span, sig_span, msg_span, empty_context));
    BOOST_CHECK(!pq::VerifyMLDSA65(pk_span, sig_span, msg_span, Span<const unsigned char>{reinterpret_cast<const unsigned char*>("x"), 1}));

    signature[0] ^= 0x01;
    BOOST_CHECK(!pq::VerifyMLDSA65(pk_span, sig_span, msg_span, empty_context));

    signature[0] ^= 0x01;
    pk[0] ^= 0x01;
    BOOST_CHECK(!pq::VerifyMLDSA65(pk_span, sig_span, msg_span, empty_context));
}

BOOST_AUTO_TEST_CASE(pq_witness_script_template)
{
    const CScript valid = CScript() << std::vector<unsigned char>(32, 0x11) << OP_CHECKPQCSIG;
    BOOST_CHECK(pq::IsPQWitnessScript(valid));

    const CScript short_hash = CScript() << std::vector<unsigned char>(31, 0x11) << OP_CHECKPQCSIG;
    BOOST_CHECK(!pq::IsPQWitnessScript(short_hash));

    const CScript wrong_opcode = CScript() << std::vector<unsigned char>(32, 0x11) << OP_CHECKSIG;
    BOOST_CHECK(!pq::IsPQWitnessScript(wrong_opcode));

    CScript trailing = valid;
    trailing << OP_TRUE;
    BOOST_CHECK(!pq::IsPQWitnessScript(trailing));

    BOOST_CHECK(!pq::IsPQWitnessScript(CScript()));
}

BOOST_AUTO_TEST_CASE(pq_multisig_script_template)
{
    std::vector<uint256> hashes;
    for (unsigned char i = 1; i <= 5; ++i) {
        uint256 hash;
        std::fill(hash.begin(), hash.end(), i);
        hashes.push_back(hash);
    }

    const CScript two_of_three = pq::BuildPQMultisigWitnessScript(2, {hashes[0], hashes[1], hashes[2]});
    pq::PQMultisigScript parsed;
    BOOST_REQUIRE(pq::ParsePQMultisigWitnessScript(two_of_three, parsed));
    BOOST_CHECK_EQUAL(parsed.m, 2U);
    BOOST_CHECK_EQUAL(parsed.n, 3U);
    BOOST_CHECK_EQUAL(parsed.hashes.size(), 3U);
    BOOST_CHECK(parsed.hashes[0] == hashes[0]);
    BOOST_CHECK(parsed.hashes[2] == hashes[2]);

    BOOST_CHECK(pq::IsPQMultisigWitnessScript(two_of_three));
    BOOST_CHECK(pq::BuildPQMultisigWitnessScript(0, {hashes[0]}).empty());
    BOOST_CHECK(pq::BuildPQMultisigWitnessScript(2, {hashes[0]}).empty());
    BOOST_CHECK(pq::BuildPQMultisigWitnessScript(1, {}).empty());
    BOOST_CHECK(!pq::IsPQMultisigWitnessScript(CScript()));
    BOOST_CHECK(!pq::IsPQMultisigWitnessScript(CScript() << OP_1 << std::vector<unsigned char>(32, 1) << OP_1));
    BOOST_CHECK(!pq::IsPQMultisigWitnessScript(pq::BuildPQMultisigWitnessScript(1, {hashes[0], hashes[0]})));
    BOOST_CHECK(!pq::IsPQMultisigWitnessScript(pq::BuildPQMultisigWitnessScript(1, {hashes[0]}) << OP_TRUE));
    BOOST_CHECK(!pq::IsPQMultisigWitnessScript(CScript() << OP_1 << std::vector<unsigned char>(32, 1) << OP_1 << OP_CHECKPQCSIG));

    const CScript one_of_five = pq::BuildPQMultisigWitnessScript(1, hashes);
    BOOST_CHECK(pq::IsPQMultisigWitnessScript(one_of_five));
    BOOST_CHECK_EQUAL(pq::CountPQCheckOpcodes(one_of_five), pq::PQ_MULTISIG_MAX_KEYS);
}

BOOST_AUTO_TEST_CASE(mldsa65_nist_kat_verify)
{
    // NIST ACVP ML-DSA-65 deterministic pure KAT, count 0.
    // Source: post-quantum-cryptography/KAT/MLDSA/kat_MLDSA_65_det_pure.rsp
    const std::string pk_hex{"e50d03fff3b3a70961abbb92a390008dec1283f603f50cdbaaa3d00bd659bc767c3f24ec864ceb07b865aa148647698df8e63f244c4de08affc0210f1560f64822961972463e403bbe97ce7a539fc013527558ad824202a90b1e9a045d89a51c3a31d0330f2099d0f5e0b9e8de8d1e340c91d6a0f61cb8a6548e2614a1b6a2ad80f4e567f0f134700b1563ccaab71f28e7bf509858d85218166dd9a0e1dfad4bee180b4cdaf6e37623558f64fd124d3d7543aade0b28fb8f193159cea7dfb172174b6c25375c9c1903636bfaa41791b1f2f16158020806a1d95979f678a46a209a8780345d2d092c52b576b5e263e870570cc1084058676fbddb2c93bc87fd81a90f7081c04fb299415f761966614aedeea40386f0dbe97512956c3f16c3e210a364de926e37374637d95d0420de7f2f72365392a6d4392018762cd6aa4d6ec629f6d0605ab86862a34c3f1fb55695ae35e736404044aad617d192e8ff07a16f5c6291c2edb0bf1d601a6b08f1c9b444e31570113124cd20eeb299d30a4546243a9f20ed36fa963edab2f494cd92f766633b97237ccc3485387f4344839f4656fbf1eb7f4f24712f432f3b74df325747405bc9ee39f42f87653322f1d23c92c981953fc107570053ce46b6741410a99cdb1888d33943e191c0a395085b9d14a3fbdc58a3ea16706c937ea44aebc9764df142010eab022c40b28e63da853ae03843bfe02eed35331571ec89895c1ea2256cb7591e63c7a5870455663ef9804b84d524470a08cda9bbbfd07ba6537473163cf030849c5f31679c610d56d5e31c0e73f23098d3a19dd39afe507e25d053e7d5b0d9b18c53b153c2d5b162558939a6e24e7ba02d1d736b6a4c93a4f3bc50d4ab16ef350b411e6f4a734be03242fd67ee47eb4ec3d453d1a9254c4e02f68a366702ef2875932b72125ee81da1c10a336b4a4990a5e36f0b59b00e3471c56314d6e92bcb7bacd6219fd99c1ca50c3342ce62cd98be9458a17cf243c60c09b106e86fab345a997f7b46d4ac1c790c37dbdb93d29c532a5cb097a30f92d47c460ec8345b17ba5db77c1a6533a9448a353663f187517a399583b2f98cb0a8dc3f64d049716a5c8aee6ede0bb6958fc70f2fce706f20622d35e9ff2a1c30dd5e71bebe4a33fd74ab768cd34a2d9ec59845a8f38b5dd6c0008b678876e493c9afc2396a16721142803f1f38c579036858a25a1a1abfae94c7dc1ecb26c1d3b4d96209be238360fc8554e33f5fba2b92abf207b677d433b58275366b836be7081d7b50f9d29652c836ffb11596317cb3aaaf4ed41441298fb386fbd9237227bb7529bf5eeb7711bc6936cd4fba98b8404dd1e8650a3a1bf29869835797b9537db1afc0f4339ad3b296401100520dd43d2cd453534f1df776c0aa184f2e5cb658fee5b54bb44d9ee13b3486c37b1fea4284327ce15400ecd93a0c01852d045c3c7af348d4786845984fde0d086c115d4fcbcfee73688ef61601ce3560d6db6f0a6be4dc05640c575a2d24a6a5b5d697ecc3a6844bf7405f68c5450b1d67b5dfcfcc8f878d787f7f57d3875fdf345f1730f9e7493e9a4acacb7b8832b0141a1bdb082a95d8be8f5280035f42f05f9ecf663fa5d03b056c43bc39ba1a6f7375961c4e94830c51e276cc4bc826518f84f51e8ea6f59a3d12ad9d5ef2ca6db70155cabd655713641a885551ab65a358d2e7baf68a39567ba2278d9493562aa4e903ad6f304d2752064d8dbc8a2bf53e24d2f77e47da1d0519212148daf2cb99453b44c7337db46390a6d67d0bbdfa980bfca35d68df1e904168f64fd6b22710eac8bab8757a9e3bb43c5f907949cddecf0321d728a2bbb74e6cc4959c1516c9b2981150f054ec05bd3844e99a7788d5d018c2dc4642969059601a6928963500f085c84cda6454dfc4be63ba82182104499d778e0e998e1cf9086d7990ed03704753f10cb4df6076341f1d556aae9a15ade459e74817fa1d9cb8d0a816afc5947c81368bda9c3a587565b3c39199bf3e24254c601c43002c37b83e43116f25ebfb206d081d81c34618e53aba8ef65af1c5dff402839d71c0319cb7696922088cb9ab3f2eee8ea79228ae12dc9aa1db9acd1309d7171b47a7043fe73cfb4e6b11a3da910f5e5e734c26b41a93452848e735d1679963a413d69a0d275ba10693fb922d8f8c32310dee718125b29d1366201399eb253ba5a1fed099f9df91e3c59c16dfe8f7074045760527327e1e5852537ae96962553b69d85da962a5a6789d19fe585e257012132a7c91feaf4c58a4fa7c126fe68406f34ebf1f371adb4b30514b18dd6e7e659df07776238e48cb7fabd08b5f6a9fc05a7ffbf019a2632c257bf79636994c807fa2f513f60940800e290c2e684d9162858bca138a8634e23b1bb4b49f77af7eb717a79b2f293f814849a8d7e0aae2a734259395c4bf6a3a8deb37a0638121a9dcf83dfecd0c6c58a8eb05c4706e395a869c3ce01d42e31466fba05a45e4181dddb177fa20fef50a770d9da14cffb55ac3e829bd932eff759eeaeebd37d3ecb38f2046528affc969b008d2f9fad5acb4682f119011cbb4ffb11dae5d91dfe9ec7ba5142086e5c09eb398e3685413a394b385a5e377c4996848d862ed7f70b3bb75cff88cf89db9146ea82b5611569a8bb67dc95ab4135c2a427f12ba1c9b50cf86d1a238ba0c99c3d82dbc90dd0f7b281494df1a25848ecadfe915a95a43247bc5a55e1e2d90ed05f70be8b2e5fc9d5b"};
    const std::string sm_hex{"0e9e903efe9d51ef5356b9794e52cf55cbfde58596f7e81faafe2921928279aab3ec9ba9a072c2c68adc72f0c2946fd4f5adb4c722a2f0e55676f1c79cbdc1d8afd19cf86156b5f7f8d012cd8245fb03fe30c62ea63110a722782367983030afadd16391b345f00d9c6d9750ae4b7099d5fcb66b944a213cf4881fa0f806e293554e869205e3e8e9abe67d0749d8c72fb882d3f3d1512f3077845787050527bde82da3cfc8ae9d0ab7827281a14f2bf6131cb79d27f4c781d0e8e42da9fdecb5be1979c9ccde17f1cc5b94f2f8e0a93d3e085ec72e221ca7d6bdad712a2c649b7bfdd0ad02306dd49cbdc298d4b23e73db05aa6a8b1514396e3032fe512d8cf58c5b61a546e1de56d98ad98c6d6a81db9865566a7cad4d533cb1d7770f2807819bb436e89045f8ac363aa6af27b5b7488d2303b10ba6e80e61ec0b8ae5850c96edeaf97ed2ebe64f77df8708c31bc6f6d4598dfc7c7ddb12b16b85adac7d8f1c2d961983ca2db804e3062c8e94d37c97181abfa111529adf15ed04dc403e9758d545cee70e868c222ed724d0f9483d7d2c5c44ad28662382ec40b7949ce08a6acb69d05a90d52ce487ce8fb6b5e5b91a2187d021ece47700f2f8eb5d2eb8e86000f14b978a051009c54ab1f1b90daa1d0d6711249d766d91a5f8c8604568bfc2f52822c52d625f451c194a5cfa4151b4fda81873e5f444144344eb75410033e2ba3d77850cae4b34495943a3880e273bb8842295ad853d1c7055a290e5ca084ba993c18810a85392ba042b7efe1e002c923723a43cc7b2dedca6123beebc4968ce42bb10d19111b3f77f519c19e9fc8111616dfd53b01eee401af9530568ffe98164e2d2e220a66422efb00bc90b07e48804c67db44f79e0595ad4a31e9b760c01e9fc239fabf55837316d7a13fd069f86563936e7b61ccb7d0dee4bd93e6b129c7da92a4516b7fa263cb6bf5940228312973b442f305dcfc40f843be2da8d693450f9ecf339bc9419f543a2fa0d4dc7793aced11d8e50d68003c2bd0212a7af1a5cfd7e8e54f14d8c627b3cd9558fbab33bf6209e485e59a9c9feecc54caa2dfece838b97b313c169cf27404cfc6dc5174856300208e10244183b2fcd28d34d67228eb9611b8f739a112178dc143fda2b8e64417e0f4c18f875eff34ec80a0fe04b5016473385a3e9c7b863b49ca05ebc3a34724a99488eba3dd49608da335a2acda60a91f3b8fb04ca30de481c0e1f17af2f13227b183345250b523257e08b58e15eb7b22a82ce581e63310a35cffb159ec276ecf3fac1ccefc23389de6c29b7e4454987611b315fb7684c72376ba448161cd82bc6a924095097c897b414750df37d34bbd2844979fbbdf68110afc3e14cce7cf963c375c92dcf65e4d633093bb8094052f8e9e6c4f3f650e9082f7346867794474a89f74e543714a5ad03ba003ffc1c716d56fb6078798e68ad4072d7db5099d0eb2c7ffdf21bcb4308965c13e0e1bd36bfab7c4267fa0c02ac393e70883b734027b9b087dabcd2c9bb65d9f769eae934c2b0415b2a5f2d7933e259ba51b2bd82fc08aa496e5fd3c4c0668e432dda489b4b9626006a2a958c0758624544279336421e92c477b09b968137686b68c5fbee84629b2c6b5506ad42198eefe6dfed5273fd74387faec972120aeaf85bec1491293362ebb2bda24eb7b3632c0950cf16f793fb333ca0025f57ce51b141cdc34456bfce530b417b00b574cbd4d13be8ef48fd3326948f7adc5b1f0398fcf0281e040407b3f9b7f79e4f1e89fb5eca34c9b387b0db3a5e98e253b999cd4c1616fd7e3fd26aa896c2118fe1e92499ddf5ff1125377a59987e84e03181262f7ad843b61b6450d92372cbcac16ba5b9b8d8deee7781f841672d91f336ce220fbfff7e32d61c98f5249e67bfef35edc3d9c3630b4f956c44c4a3e93f851c7775b64d759f2632b5ee38f0f3fff016a1fd3999b50c4f1de82cec0f11c34e494d51ad34df7bd812899daec5dfbd1b8405baf261e1da7898ba1dc1ced8afa4c23d662859d8a68205b62b6f908e2411d3a125e71442f74fc08b02e65195a63f198e1cb6c408e6a1b157d2a4b85a792cac2a07ddaea79c5858ce0ebdcdeab199483e2367f9b4785344447dca9251eb3df906cf4934228c4c028495f00e130722e175243791680bf540ca60e4c17c910637f6db35c1670d5c6d7e8264fa97fa540c870c87d1aa441599ee6fe6c22eabf8fc49c824b3bfac6491a2349ea33c4cb6cb19c0facb7d0cdb62db2ba56a5c337f9fe7b4ab5936275f98fe487b6c4805be709f67456caebd3043737a5974b0ca932b19c435bed01010c4617d350d803ff22dbbb3442189d9f81a0e5b47edfa4ea0a832fb14d27b19be226b42910ed10ac2d404abd96262bde3c391b238fa9bcfd3734275dacfc411811e01b1178750c745fe9462740c3f91f130535a7feb6be25b34a3314666ebaef01f5ec8b656add9b87e59c5bae71153e91be21505f27246035ec6c2569d7f165723a169cda18aaadb1481d84976da019a149b02f5b1f9b8c090a8115ecb3be65423aa1461e35c804a411b1cb191a8734233ca7a42acaee8eb4f451aa3089b9542a3c65e92a3a74b14443d1a8d72846fa7846098ec3233d2553ed4ab542c8c425cbabb94bb2fdb5223acb999ba31a19a0ff9b646fc4297832d36722e0af0c03899c8ce17c79303b091512f0106b4285e6e8faf09325f0bc3d8d724575c9556931a4dc34c93d81a79f25199ed712a97309630b5635ae067edd4e17be9d4e194905f8d3c7c6ad93bd219beac7c389f62f8adec30a72bcbc15e8586b9e2b057140eb95fadd960389230edb3925dd9a7deb86f72502ffcebbe9a65a99e6cecf61823f9cd326f298b9430a0f476e57093895e26b0375c327b29c3e37f14474af815dd90cfbc8e61fc2f0b528b3db0e5a5407db99c3c5c2862e3b68084305e93c79f1b962a6a5d28c76969e1d5d1e82ad831ee1b6238208890db7006b395771e34c1a0d25ebf651273ba3d495417033163b46f6a176b79c446c92ebbed4bc84f0e1effc0b38d3e269cd39f392472f1634acd1bd178a8ea5a54e045c45e19d54bc286e9fb0e324c30e00593529aa28f7b66288144ba6db9ff9f368565944bf776e93e27741fd7ded89144bad8a3c1287498973d7cd8d883fe3012db6af76e9ee1dfc189e1e7f97f1e23b288c5776de731b286a80fa349b09db359a5cfafc83c46de3b43cfe9e96270e18749a3af460d1312c4eb058935f13eaa29e8836877a88734356a816b319178776310086551003227f0b191aa6058cf8209de79cf106d57c4b769f142054ccc16b0348bf620f1a28dca8ff02e11fdae7cd155383b59e4acdfc53795786b759b5a03abb1b25adccf711e30ce1b783dbf75421d6ca5e146c6deca0da3078575c936063131c14f57ec4eef5fa5047f3e3be6fe2d3940878f905ee5c7e46cfa43575b64b6a5f71eb715e2cf1aa514df138234317b401d57f1a61ff08a0eedaa6b4370e61003532fffabfbe368eb465230b7f25c80bf73ae239b9deb8ce54b64bfc06820c01507aa2d9a8a6a9f5ed2d8912b4e1b43192baee1e10df1c15c88f7fb4381cac124848b55549239e2f1acc7a4352c4aeb56307d670ea52217b272345effaba37c04dccf9f4d8a9c89e2d51ee3cfd8a53e369256800af40e230d2c554114e99db275e8f8dc34ad6f2ecca886e018bce9822041a9196d4efe9ec952ae2ff4fc8256084923075295a82034909942c87b64e5bb941eae7de6cba2540c594b3f1f4a24d6fc25d1182a88b9e6dc4616a3a76d03523e8c34c71684d8c5e5be134402df6153e9230f6e013ec6131e5af35a4b8c5aa227b2452cc8232bbc904d4b822eeddf96c89b16af80856afe9d5a66f914b81b2d52efc451e6f3d92cfba8070a9b3957e74db749c1b94dc5acd950b6a553909229fd916a1cfd56701f57a0971224070eb24d3718a665dda9b4ca9171ffbdfea55ef194f91ecc61d04cf5068cb3b7e481073b9396e8ec349e5257db91f0f00d9df9d3b465ca93c15c9efefb9aed057343eb169b206aa0db60db319801899a2b6527e1f97263444599b555dab700dffc302d6767385f982c78b4932ca12a16d575752b915b034dd69f3473c52097fc6078dd7ef6462b820bee65980510367235191d900033f13b7e2bd43cd423fbed47aa54377f67be5583c1c385c659449bf202032502d2db40101cdb5543ddfcea652c5b3c711d932c2c22ec67256b194e5bcab3ae054d02b22e7193c7c32aa3a958822cd5917117f53569ad42a5b30a64781355d22ff3bb70b76430b7e8e538df4c5411a09e6fecc4086d86aebfe497315056d11660165b47383302d6461a7f0f2d0c6e894c33c71c1c4eaa715d55ec369bbf7d86623a7b2b76bed3b1356ed80f8a1ee77229ab6cddd96eaa724fa740b480ae6fb1768c67adc5ce85dcf0f46026fdcdb4f346c60c2478f6da4b33fc06a0645fb5629b80e96d6f78aa4ae1c5cefefb24912de843f509e9609fc969be9a66c28d5608d6bcdc6bc0e6ca5752142e196679935fc745f1a84fed03d47276e29ffefa61b4232b737583c1c2e93752a7acbac2f747698b9b023a4000122a706c758fd300000000000000000000000000000000000000000000000000080f13161a1e6dbbc4375136df3b07f7c70e639e223e"};
    const std::string msg_hex{"6dbbc4375136df3b07f7c70e639e223e"};
    const std::string ctx_hex{"480c658c0cb3e040bde084345cef0df7"};

    const std::vector<unsigned char> pk = ParseHex(pk_hex);
    const std::vector<unsigned char> sm = ParseHex(sm_hex);
    const std::vector<unsigned char> msg = ParseHex(msg_hex);
    const std::vector<unsigned char> ctx = ParseHex(ctx_hex);
    constexpr size_t mlen = 16;
    BOOST_REQUIRE_EQUAL(msg.size(), mlen);
    BOOST_REQUIRE_GT(sm.size(), mlen);

    // NIST ACVP signed-message vectors are sig || msg.
    const std::vector<unsigned char> sig(sm.begin(), sm.end() - mlen);
    const std::vector<unsigned char> signed_msg(sm.end() - mlen, sm.end());
    BOOST_REQUIRE_EQUAL(pk.size(), pq::MLDSA65_PUBKEY_SIZE);
    BOOST_REQUIRE_EQUAL(sig.size(), pq::MLDSA65_SIGNATURE_SIZE);
    BOOST_CHECK(signed_msg == msg);

    const Span<const unsigned char> pk_span{pk.data(), pk.size()};
    const Span<const unsigned char> sig_span{sig.data(), sig.size()};
    const Span<const unsigned char> msg_span{msg.data(), msg.size()};
    const Span<const unsigned char> ctx_span{ctx.data(), ctx.size()};
    BOOST_CHECK(pq::VerifyMLDSA65(pk_span, sig_span, msg_span, ctx_span));

    std::vector<unsigned char> tampered = sig;
    tampered[0] ^= 0x01;
    const Span<const unsigned char> tampered_span{tampered.data(), tampered.size()};
    BOOST_CHECK(!pq::VerifyMLDSA65(pk_span, tampered_span, msg_span, ctx_span));
}
BOOST_AUTO_TEST_CASE(pq_p2wsh_script_verification)
{
    std::vector<unsigned char> pk(pq::MLDSA65_PUBKEY_SIZE);
    std::vector<unsigned char> sk(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk.data(), sk.data()), 0);

    uint256 pk_hash;
    CSHA256().Write(pk.data(), pk.size()).Finalize(pk_hash.begin());
    const std::vector<unsigned char> pk_hash_bytes = ToByteVector(pk_hash);
    const CScript witness_script = CScript() << pk_hash_bytes << OP_CHECKPQCSIG;
    BOOST_CHECK(pq::BuildPQWitnessScript(Span<const unsigned char>{pk.data(), pk.size()}) == witness_script);
    uint256 script_hash;
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(script_hash.begin());
    const CScript script_pubkey = CScript() << OP_0 << ToByteVector(script_hash);

    const CTxDestination pq_destination{WitnessV0ScriptHash(script_hash)};
    const std::string pq_address = EncodeDestination(pq_destination);
    BOOST_CHECK(DecodeDestination(pq_address) == pq_destination);

    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.emplace_back(COutPoint(TxidFromString("0x9100"), 0));
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    const CTransaction unsigned_tx{mtx};
    PrecomputedTransactionData unsigned_txdata(unsigned_tx);
    const uint256 sighash = SignatureHash(witness_script, unsigned_tx, 0, SIGHASH_ALL, 1000,
                                          SigVersion::WITNESS_V0, &unsigned_txdata);

    const std::vector<unsigned char> context{'R', 'C', 'P', 'U', '-', 'P', 'Q', '-', 'T', 'X', '-', 'v', '1'};
    std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
    size_t signature_len{0};
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
                            signature.data(), &signature_len,
                            sighash.begin(), sighash.size(),
                            context.data(), context.size(), sk.data()),
                        0);
    BOOST_REQUIRE_EQUAL(signature_len, signature.size());

    const auto make_witness = [&](const std::vector<unsigned char>& sig) {
        CScriptWitness witness;
        const auto append_shards = [&](const std::vector<unsigned char>& data) {
            for (size_t offset = 0; offset < data.size(); offset += 80) {
                const size_t count = std::min<size_t>(80, data.size() - offset);
                witness.stack.emplace_back(data.begin() + offset, data.begin() + offset + count);
            }
        };
        append_shards(pk);
        append_shards(sig);
        witness.stack.emplace_back(witness_script.begin(), witness_script.end());
        return witness;
    };

    const auto verify = [&](const std::vector<unsigned char>& sig) {
        CMutableTransaction tx = mtx;
        tx.vin[0].scriptWitness = make_witness(sig);
        const CTransaction signed_tx{tx};
        PrecomputedTransactionData txdata(signed_tx);
        const TransactionSignatureChecker checker(&signed_tx, 0, 1000, txdata, MissingDataBehavior::FAIL);
        ScriptError err{};
        const bool ok = VerifyScript(CScript(), script_pubkey, &tx.vin[0].scriptWitness,
                                     SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_PQ,
                                     checker, &err);
        return std::make_pair(ok, err);
    };

    const auto [ok, err] = verify(signature);
    BOOST_CHECK_MESSAGE(ok, ScriptErrorString(err));

    std::vector<unsigned char> tampered = signature;
    tampered[0] ^= 0x01;
    const auto [tampered_ok, tampered_err] = verify(tampered);
    BOOST_CHECK(!tampered_ok);
    BOOST_CHECK(tampered_err == SCRIPT_ERR_PQ_SIGNATURE);

    // Truncated and extended signatures must fail the exact-size check.
    const auto [truncated_ok, truncated_err] = verify(
        std::vector<unsigned char>(signature.begin(), signature.end() - 1));
    BOOST_CHECK(!truncated_ok);
    BOOST_CHECK(truncated_err == SCRIPT_ERR_PQ_SIGNATURE);

    std::vector<unsigned char> extended = signature;
    extended.push_back(0x00);
    const auto [extended_ok, extended_err] = verify(extended);
    BOOST_CHECK(!extended_ok);
    BOOST_CHECK(extended_err == SCRIPT_ERR_PQ_SIGNATURE);

    // 41 signature shards + 25 pubkey shards leaves the opcode one item short.
    const auto [short_ok, short_err] = verify(
        std::vector<unsigned char>(signature.begin(), signature.begin() + 41 * 80));
    BOOST_CHECK(!short_ok);
    BOOST_CHECK(short_err == SCRIPT_ERR_INVALID_STACK_OPERATION);

    // Context is part of the domain separation.
    const std::vector<unsigned char> wrong_context{'R', 'C', 'P', 'U', '-', 'P', 'Q', '-', 'T', 'X', '-', 'v', '2'};
    BOOST_CHECK(!pq::VerifyMLDSA65(
        Span<const unsigned char>{pk.data(), pk.size()},
        Span<const unsigned char>{signature.data(), signature.size()},
        Span<const unsigned char>{sighash.begin(), sighash.size()},
        Span<const unsigned char>{wrong_context.data(), wrong_context.size()}));
}

BOOST_AUTO_TEST_CASE(pq_check_opcode_count)
{
    const std::vector<unsigned char> hash(32, 0x11);
    const CScript canonical = CScript() << hash << OP_CHECKPQCSIG;
    BOOST_CHECK_EQUAL(pq::CountPQCheckOpcodes(canonical), 1U);

    // Non-template script that still executes OP_CHECKPQCSIG; the policy cap
    // must count this opcode even though IsPQWitnessScript() rejects it.
    const CScript non_template = CScript() << hash << OP_CHECKPQCSIG << OP_DROP << OP_1;
    BOOST_CHECK(!pq::IsPQWitnessScript(non_template));
    BOOST_CHECK_EQUAL(pq::CountPQCheckOpcodes(non_template), 1U);

    // Multiple verifications in one script are counted individually.
    CScript multiple;
    for (int i = 0; i < 9; ++i) multiple << OP_CHECKPQCSIG;
    BOOST_CHECK_EQUAL(pq::CountPQCheckOpcodes(multiple), 9U);

    // A byte 0xbb inside pushed data is not an executed opcode.
    const CScript data_only = CScript() << std::vector<unsigned char>{0xbb};
    BOOST_CHECK_EQUAL(pq::CountPQCheckOpcodes(data_only), 0U);
}

BOOST_AUTO_TEST_CASE(mldsa65_deterministic_keygen)
{
    std::vector<unsigned char> seed(pq::MLDSA65_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(0x31 + i);
    const Span<const unsigned char> seed_span{seed.data(), seed.size()};

    std::vector<unsigned char> pk1, sk1, pk2, sk2;
    BOOST_REQUIRE(pq::MLDSA65KeyPairFromSeed(pk1, sk1, seed_span));
    BOOST_REQUIRE(pq::MLDSA65KeyPairFromSeed(pk2, sk2, seed_span));
    BOOST_CHECK_EQUAL(pk1.size(), pq::MLDSA65_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(sk1.size(), PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
    BOOST_CHECK(pk1 == pk2);
    BOOST_CHECK(sk1 == sk2);

    std::vector<unsigned char> other_seed = seed;
    other_seed[0] ^= 0x01;
    std::vector<unsigned char> pk3, sk3;
    BOOST_REQUIRE(pq::MLDSA65KeyPairFromSeed(pk3, sk3,
        Span<const unsigned char>{other_seed.data(), other_seed.size()}));
    BOOST_CHECK(pk1 != pk3);
    BOOST_CHECK(sk1 != sk3);

    std::vector<unsigned char> short_seed(seed.begin(), seed.end() - 1);
    std::vector<unsigned char> pk4, sk4;
    BOOST_CHECK(!pq::MLDSA65KeyPairFromSeed(pk4, sk4,
        Span<const unsigned char>{short_seed.data(), short_seed.size()}));
    BOOST_CHECK(pk4.empty());
    BOOST_CHECK(sk4.empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(pq_regtest_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(regtest_pq_activation_at_500)
{
    const auto& consensus = Params().GetConsensus();
    BOOST_CHECK_EQUAL(consensus.nPQActivationHeight, 500);
    BOOST_CHECK_EQUAL(consensus.nPQMultisigHeight, 600);
    BOOST_CHECK_EQUAL(consensus.nCTSunsetHeight, 500);
    BOOST_CHECK_EQUAL(consensus.nECDSASunsetHeight, 600);

    const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);

    const unsigned int before = GetBlockScriptFlags(*tip, *m_node.chainman, 499);
    const unsigned int at = GetBlockScriptFlags(*tip, *m_node.chainman, 500);
    BOOST_CHECK((before & SCRIPT_VERIFY_PQ) == 0);
    BOOST_CHECK((at & SCRIPT_VERIFY_PQ) != 0);

    const unsigned int before_multisig = GetBlockScriptFlags(*tip, *m_node.chainman, 599);
    const unsigned int at_multisig = GetBlockScriptFlags(*tip, *m_node.chainman, 600);
    BOOST_CHECK((before_multisig & SCRIPT_VERIFY_PQMULTISIG) == 0);
    BOOST_CHECK((at_multisig & SCRIPT_VERIFY_PQMULTISIG) != 0);
}

BOOST_AUTO_TEST_CASE(regtest_500_pq_spend_gate)
{
    std::vector<unsigned char> pk(pq::MLDSA65_PUBKEY_SIZE);
    std::vector<unsigned char> sk(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk.data(), sk.data()), 0);

    uint256 pk_hash;
    CSHA256().Write(pk.data(), pk.size()).Finalize(pk_hash.begin());
    const CScript witness_script = CScript() << ToByteVector(pk_hash) << OP_CHECKPQCSIG;
    uint256 script_hash;
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(script_hash.begin());
    const CScript script_pubkey = CScript() << OP_0 << ToByteVector(script_hash);

    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.emplace_back(COutPoint(TxidFromString("0x9200"), 0));
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    const CTransaction unsigned_tx{mtx};
    PrecomputedTransactionData unsigned_txdata(unsigned_tx);
    const uint256 sighash = SignatureHash(witness_script, unsigned_tx, 0, SIGHASH_ALL, 1000,
                                          SigVersion::WITNESS_V0, &unsigned_txdata);

    const std::vector<unsigned char> context{'R', 'C', 'P', 'U', '-', 'P', 'Q', '-', 'T', 'X', '-', 'v', '1'};
    std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
    size_t signature_len{0};
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
                            signature.data(), &signature_len,
                            sighash.begin(), sighash.size(),
                            context.data(), context.size(), sk.data()),
                        0);
    BOOST_REQUIRE_EQUAL(signature_len, signature.size());

    CScriptWitness witness;
    const auto append_shards = [&](const std::vector<unsigned char>& data) {
        for (size_t offset = 0; offset < data.size(); offset += 80) {
            const size_t count = std::min<size_t>(80, data.size() - offset);
            witness.stack.emplace_back(data.begin() + offset, data.begin() + offset + count);
        }
    };
    append_shards(pk);
    append_shards(signature);
    witness.stack.emplace_back(witness_script.begin(), witness_script.end());

    const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);
    const unsigned int before = GetBlockScriptFlags(*tip, *m_node.chainman, 499);
    const unsigned int at = GetBlockScriptFlags(*tip, *m_node.chainman, 500);

    const auto verify = [&](unsigned int flags, ScriptError& err) {
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata(tx);
        const TransactionSignatureChecker checker(&tx, 0, 1000, txdata, MissingDataBehavior::FAIL);
        return VerifyScript(CScript(), script_pubkey, &witness, flags, checker, &err);
    };

    ScriptError before_err{};
    BOOST_CHECK(!verify(before, before_err));
    BOOST_CHECK(before_err == SCRIPT_ERR_BAD_OPCODE);

    ScriptError at_err{};
    BOOST_CHECK_MESSAGE(verify(at, at_err), ScriptErrorString(at_err));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(pq_mainnet_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(mainnet_schedule_at_40000)
{
    const auto& consensus = Params().GetConsensus();
    BOOST_CHECK_EQUAL(consensus.nPQActivationHeight, 40000);
    BOOST_CHECK_EQUAL(consensus.nCTSunsetHeight, 40000);
    BOOST_CHECK_EQUAL(consensus.nECDSASunsetHeight, 145120);
    BOOST_CHECK_EQUAL(consensus.nPQCTActivationHeight, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(consensus.nPQCTV5ActivationHeight, 100000);

    const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);

    const unsigned int before = GetBlockScriptFlags(*tip, *m_node.chainman, 39999);
    const unsigned int at = GetBlockScriptFlags(*tip, *m_node.chainman, 40000);
    BOOST_CHECK((before & SCRIPT_VERIFY_PQ) == 0);
    BOOST_CHECK((at & SCRIPT_VERIFY_PQ) != 0);
}

BOOST_AUTO_TEST_SUITE_END()

struct PQTestnetSetup : public TestingSetup {
    PQTestnetSetup() : TestingSetup{ChainType::RCPUTESTNET} {}
};

BOOST_FIXTURE_TEST_SUITE(pq_testnet_tests, PQTestnetSetup)

BOOST_AUTO_TEST_CASE(testnet_schedule_at_35000)
{
    const auto& consensus = Params().GetConsensus();
    BOOST_CHECK_EQUAL(consensus.nPQActivationHeight, 35000);
    BOOST_CHECK_EQUAL(consensus.nCTSunsetHeight, 35000);
    BOOST_CHECK_EQUAL(consensus.nECDSASunsetHeight, 45000);
    BOOST_CHECK_EQUAL(consensus.nPQCTActivationHeight, 35000);
    BOOST_CHECK_EQUAL(consensus.nPQCTV5ActivationHeight, 40000);

    const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);

    const unsigned int before = GetBlockScriptFlags(*tip, *m_node.chainman, 34999);
    const unsigned int at = GetBlockScriptFlags(*tip, *m_node.chainman, 35000);
    BOOST_CHECK((before & SCRIPT_VERIFY_PQ) == 0);
    BOOST_CHECK((at & SCRIPT_VERIFY_PQ) != 0);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(pq_block_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(pq_spend_at_regtest_block_500)
{
    std::vector<unsigned char> pk(pq::MLDSA65_PUBKEY_SIZE);
    std::vector<unsigned char> sk(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk.data(), sk.data()), 0);
    uint256 pk_hash;
    CSHA256().Write(pk.data(), pk.size()).Finalize(pk_hash.begin());
    const CScript witness_script = CScript() << ToByteVector(pk_hash) << OP_CHECKPQCSIG;
    uint256 script_hash;
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(script_hash.begin());
    const CScript pq_spk = CScript() << OP_0 << ToByteVector(script_hash);

    // Fund a P2WSH PQ output at height 101.
    const CAmount pq_amount = 1 * COIN;
    auto tx1 = CreateValidMempoolTransaction(
        m_coinbase_txns[0], 0, 1, coinbaseKey, pq_spk, pq_amount, /*submit=*/false);
    const CBlock block1 = CreateAndProcessBlock({tx1}, CScript() << OP_TRUE);
    BOOST_REQUIRE_EQUAL(block1.vtx.size(), 2);
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(), 101);

    // Mine to 498; block 499 is the last pre-activation block and block 500
    // is the activation block.
    mineBlocks(397);
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(), 498);

    CMutableTransaction tx2;
    tx2.nVersion = 2;
    tx2.vin.emplace_back(COutPoint(tx1.GetHash(), 0));
    tx2.vout.emplace_back(pq_amount - 1000, CScript() << OP_TRUE);

    const CTransaction tx2_unsigned{tx2};
    PrecomputedTransactionData tx2_data(tx2_unsigned);
    const uint256 sighash = SignatureHash(witness_script, tx2_unsigned, 0, SIGHASH_ALL, pq_amount,
                                          SigVersion::WITNESS_V0, &tx2_data);
    const std::vector<unsigned char> context{'R', 'C', 'P', 'U', '-', 'P', 'Q', '-', 'T', 'X', '-', 'v', '1'};
    std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
    size_t signature_len{0};
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
                            signature.data(), &signature_len,
                            sighash.begin(), sighash.size(),
                            context.data(), context.size(), sk.data()),
                        0);
    BOOST_REQUIRE_EQUAL(signature_len, signature.size());

    CScriptWitness witness;
    const auto append_shards = [&](const std::vector<unsigned char>& data) {
        for (size_t offset = 0; offset < data.size(); offset += 80) {
            const size_t count = std::min<size_t>(80, data.size() - offset);
            witness.stack.emplace_back(data.begin() + offset, data.begin() + offset + count);
        }
    };
    append_shards(pk);
    append_shards(signature);
    witness.stack.emplace_back(witness_script.begin(), witness_script.end());
    tx2.vin[0].scriptWitness = witness;

    // A block at height 499 mined before activation must reject the PQ spend.
    const CBlock pre_activation = CreateBlock({tx2}, CScript() << OP_TRUE, m_node.chainman->ActiveChainstate());
    const bool pre_ok = m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(pre_activation), /*force_processing=*/true, /*min_pow_checked=*/true, nullptr);
    // Depending on where the pre-activation check is reached, the block may be
    // rejected outright or accepted into block storage but not connected.
    BOOST_CHECK(!pre_ok || m_node.chainman->ActiveChain().Height() == 498);
    BOOST_CHECK_EQUAL(m_node.chainman->ActiveChain().Height(), 498);

    // Advance one empty block to the last pre-activation height.
    SetMockTime(GetTime() + 1);
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(), 499);

    // Advance the mock time so the valid activation block has a distinct hash.
    SetMockTime(GetTime() + 1);
    const CBlock activation_block = CreateAndProcessBlock({tx2}, CScript() << OP_TRUE);
    BOOST_REQUIRE_EQUAL(activation_block.vtx.size(), 2);
    BOOST_CHECK_EQUAL(m_node.chainman->ActiveChain().Height(), 500);
}

BOOST_AUTO_TEST_SUITE_END()
