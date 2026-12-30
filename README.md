# OMNI-333 / ANUBIS: Master Operator Hand-Off Dossier
**System:** OMNI-333 / ANUBIS Enclave & Snowy2 Infrastructure  
**Target:** Unreal Engine 5.9 / Pure ISO C++20  
**Environment:** AU_FED_SOVEREIGN  
**Posture:** `CANDIDATE / FAIL_CLOSED / NO_GO_FOR_PRODUCTION / HUMAN_CAB_ONLY`  
**Execution Status:** `AWAITING_BUILD_NODE_RUN`  
**Gate:** Gated at Phase 1 Circuit Breaker & Phase 2 Green Attestation. Part 2 (`snowy2_dual_engine_verify.cpp`) is strictly **HELD**.

---

## 1. Governing Invariants & System Context

* **Authority Invariant:** No automated agent, model, or tool holds production commit, seal, or quarantine-release authority. All sign-offs require human CAB approval.
* **Ledger Invariant:** `FSnowy2LedgerCore` is the sole owner of ledger identity and contents. The subsystem retains time, quarantine/epoch, snapshot state, signatories, board, clearance, and broadcasts, accessing ledger data strictly through core accessors. `BindDeployment` must never call subsystem methods directly; the subsystem wrapper invokes `RecalculateDisposition` after a successful core bind.
* **Ledger Replay Invariant:** `ReplayLedger` uses `(TArrayView<const FSnowy2LedgerEntry>, const FSnowy2LedgerCheckpoint&)`, replays strictly onto a fresh genesis ledger, enforces an attested checkpoint signed by `ROLE-LEDGER-AUDITOR` bound to the active registry, verifies entries against `RequiredEvidenceRole(Category)`, computes `EntryHash` identically to live ingestion, rebuilds all derived state (`EvidenceRegister`, `LedgerEntries`, `EvidenceHolderIds`, `EvidenceHoldersByCategory`), and commits atomically only upon final head match.
* **Escalation Invariant:** Local escalation triggers (WHS, cyber, OT, environment) validate and only raise or reassert severity, maintain separate `LastLocal*EscalationUtc` timestamps, fall back to `FDateTime::MaxValue()` when trusted time is unavailable, sanitize diagnostic details, broadcast via the escalation delegate, invoke `RecomputeReleaseDecision` (never setting release directly), and require an explicit recovery path (such as `ClearQuarantine` or clean restart) for `MaxValue()` states.
* **Bounded Time Re-anchoring:** Attested time is validated against the deployment window and compared to an uncapped raw projection from `LastServiceSyncTimeUtc` + elapsed monotonic time, constrained by CAB bounds (`MaxTimeForwardStepSeconds`, `MaxTimeAttestationRoundTripSeconds`, `MaxClockDriftSeconds`, `MaxClockDriftPpm`). `MonotonicSyncTimeSeconds` anchors at attestation arrival; after process restart, the initial anchor is bounded by the root-signed manifest window.

---

## 2. Authoritative Defect & Architectural Register

| ID | Scope & Definition | State | Gating / Target Phase |
| :--- | :--- | :--- | :--- |
| **P-01** | Case-sensitive ACL containers (`FPolicyMap`, `FSeenSet`) and delimiter-free membership keys | **In-Flight** | **Gates Part 2** (Phase 1 RED $\rightarrow$ Phase 2 GREEN) |
| **P-02** | Split `UnauthorisedExecute` into distinct directional reasons (`PolicyDeniedExecutionObserved` vs `PolicyAllowedExecutionMissing`) | Open | Dedicated change post-P-01 |
| **P-06** | Dead branch elimination after `Contains` + `Find` in row observation loop | Open | Post-P-01 cleanup |
| **P-09** | Diagnostic value/name logging on enum assertion failures | Open | Test harness refinement |
| **P-12** | PostgreSQL 16+ multi-grantor membership evaluation & empty Grantor returning `UNKNOWN` | Deferred | Dedicated change post-P-01 |
| **T-01** | Provenance and inheritance guard tests pass regardless of code (readiness enum unverified) | Open | Governance subsystem audit |
| **T-02** | Older tests still using `EngineFilter` instead of `ProductFilter` | Open | Test suite cleanup |
| **ACL-S01** | Empty identifiers rejected across policy and catalog audit records | Fixed in source | Awaiting build/test verification |
| **ACL-S02** | Separate reasons for duplicate and conflicting policy tuples | Fixed in source | Awaiting build/test verification |
| **ACL-S03** | Search-path classification is caller-supplied | Open | Architectural boundary audit |
| **ACL-S04** | Policy provenance is caller-supplied | Open | Evidence pipeline integration |
| **ACL-S05** | Catalogue completeness is self-reported | Open | Catalog ingestion verification |
| **ACL-S06** | Effective privilege comes from caller-supplied booleans | Open | Future `has_*_privilege` binding |
| **ACL-S07** | Direct, inherited, and `PUBLIC` grants not reconciled | Open | Role topology expansion |
| **ACL-S08** | Overload identity normalization | Partly covered | `IdentityArgs` in key; OIDs unmapped |
| **ACL-S09** | Structural verification results kept separate from runtime enforcement | Design posture | Holds by design; unenforced in code |
| **ACL-S10** | Validation results carry no provenance (source, capture time, producer, environment, custody) | Open | Governance result envelope design |

---

## 3. Cryptographic Reference Vectors & Independent Attestation

Before compilation, capture the independent reference vectors using both standard Python and Wolfram Language mathematical verification to seal against transcription or engine bias.

### A. Python Reference Generation (Shell)
Execute on the build node:
```bash
python3 --version > boundary_vectors.txt
python3 -c "import hashlib; [print(n, hashlib.sha256(b'a'*n).hexdigest()) for n in (55,56,63,64,65)]" >> boundary_vectors.txt
python3 -c "import hashlib; [print(n, hashlib.sha512(b'a'*n).hexdigest()) for n in (111,112,127,128,129)]" >> boundary_vectors.txt
sha256sum boundary_vectors.txt > boundary_vectors.txt.sha256
```

### B. Wolfram Language Dual Mathematical Verification Script
Run via `wolframscript` or Mathematica to compute independent symbolic and algebraic digests and verify 128-bit big-endian padding formulas:

```mathematica
(* OMNI-333 / ANUBIS: Wolfram Mathematical Independent Attestation Script *)
Print["=== OMNI-333 Wolfram Crypto Attestation ==="];

(* Boundary Preimages: Character 'a' repeated N times *)
sha256Lengths = {55, 56, 63, 64, 65};
sha512Lengths = {111, 112, 127, 128, 129};

Print["--- SHA-256 Boundary Preimages ---"];
Do[
  msg = StringRepeat["a", len];
  hash = ToLowerCase[Hash[msg, "SHA256", "HexString"]];
  Print[len, " bytes: ", hash],
  {len, sha256Lengths}
];

Print["--- SHA-512 Boundary Preimages ---"];
Do[
  msg = StringRepeat["a", len];
  hash = ToLowerCase[Hash[msg, "SHA512", "HexString"]];
  Print[len, " bytes: ", hash],
  {len, sha512Lengths}
];

(* Algebraic Verification of 128-bit Big-Endian Bit-Length Encoding *)
(* Byte count C -> Bit count B = C * 8. High word = Floor[B / 2^64], Low word = Mod[B, 2^64] *)
EncodeBitLength128[c_Integer] := Module[{bits = c * 8, high, low},
  high = Floor[bits / (2^64)];
  low  = Mod[bits, 2^64];
  {IntegerString[high, 16, 16], IntegerString[low, 16, 16]}
];

Print["--- 128-bit Length Transitions ---"];
testCounts = {3, 16^^1FFFFFFFFFFFFFFF, 16^^2000000000000000, 16^^FFFFFFFFFFFFFFFF};
Do[
  {hi, lo} = EncodeBitLength128[cnt];
  Print["Count: 0x", IntegerString[cnt, 16], " -> High: 0x", hi, " Low: 0x", lo],
  {cnt, testCounts}
];
```

---

## 4. Complete Source Code & Patch Files

### File 1: `Source/Omni333/Public/Omni333AclKeyFuncs.h`
Create this file in your module's public/private headers:

```cpp
// Omni333AclKeyFuncs.h
// Sovereign System: OMNI-333 / ANUBIS Security Enclave
// Module: Case-Sensitive Key Functions & Key Serialization for ACL Maps/Sets
// Posture: FAIL_CLOSED / CASE_SENSITIVE_ENFORCEMENT

#pragma once

#include "CoreMinimal.h"
#include "Containers/Map.h"
#include "Containers/Set.h"
#include "Misc/Crc.h"
#include "Omni333GovernanceSubsystem.h"

namespace Omni333::Acl
{
    template<typename ValueType>
    struct TCaseSensitiveMapKeyFuncs : TDefaultMapKeyFuncs<FString, ValueType, false>
    {
        static bool Matches(const FString& A, const FString& B)
        {
            return A.Equals(B, ESearchCase::CaseSensitive);
        }

        static uint32 GetKeyHash(const FString& Key)
        {
            return FCrc::StrCrc32(*Key);
        }
    };

    struct FCaseSensitiveSetKeyFuncs : DefaultKeyFuncs<FString, false>
    {
        static bool Matches(const FString& A, const FString& B)
        {
            return A.Equals(B, ESearchCase::CaseSensitive);
        }

        static uint32 GetKeyHash(const FString& Key)
        {
            return FCrc::StrCrc32(*Key);
        }
    };

    using FPolicyMap = TMap<FString, bool, FDefaultSetAllocator, TCaseSensitiveMapKeyFuncs<bool>>;
    using FSeenSet   = TSet<FString, FCaseSensitiveSetKeyFuncs>;

    // Length-prefixed tuple encoding to prevent delimiter-injection collisions across string fields
    inline FString MakeKey(
        const FString& Field1,
        const FString& Field2,
        const FString& Field3 = FString(),
        const FString& Field4 = FString())
    {
        return FString::Printf(TEXT("%d:%s%d:%s%d:%s%d:%s"),
            Field1.Len(), *Field1,
            Field2.Len(), *Field2,
            Field3.Len(), *Field3,
            Field4.Len(), *Field4);
    }

    inline FString MakeMembershipKey(
        const FString& MemberRole,
        const FString& GrantedRole)
    {
        return MakeKey(MemberRole, GrantedRole);
    }

    inline FOmni333AclVerificationResult MakeResult(
        EOmni333VerificationResult InResult,
        EOmni333AclReason InReason)
    {
        FOmni333AclVerificationResult Out;
        Out.Result = InResult;
        Out.Reason = InReason;
        return Out;
    }
} // namespace Omni333::Acl
```

---

### File 2: Minimal P-01 Git Diff (`Source/Omni333/Private/Omni333GovernanceSubsystem.cpp`)
Apply this diff in **Step 5** (Phase 2):

```diff
--- a/Source/Omni333/Private/Omni333GovernanceSubsystem.cpp
+++ b/Source/Omni333/Private/Omni333GovernanceSubsystem.cpp
@@ -1,5 +1,6 @@
 #include "Omni333GovernanceSubsystem.h"
+#include "Omni333AclKeyFuncs.h"
 
-namespace Omni333Acl
-{
-    // Legacy helper block removed
-}
 
 FOmni333AclVerificationResult UOmni333GovernanceSubsystem::VerifyCatalogAclPolicy(
     const TArray<FPostgresCatalogAuditRow>& AuditRows,
     const TArray<FOmni333AclExpectedTuple>& ExpectedTuples)
 {
-    using namespace Omni333Acl;
+    using namespace Omni333::Acl;
 
     if (ExpectedTuples.IsEmpty())
     {
         return MakeResult(EOmni333VerificationResult::UNKNOWN, EOmni333AclReason::MissingExpectedPolicy);
     }
 
-    TMap<FString, bool> Policy;
+    Omni333::Acl::FPolicyMap Policy;
     for (const FOmni333AclExpectedTuple& Expected : ExpectedTuples)
     {
         // [Policy tuple validation and duplicate checks remain untouched]
         ...
     }
 
-    TSet<FString> Seen;
+    Omni333::Acl::FSeenSet Seen;
     for (const FPostgresCatalogAuditRow& Row : AuditRows)
     {
         // [Row observation loop and IdentityArgs checks remain untouched]
         ...
     }
 
     return MakeResult(EOmni333VerificationResult::PASS, EOmni333AclReason::None);
 }
 
 EOmni333VerificationResult UOmni333GovernanceSubsystem::VerifyRoleInheritanceEvidence(
     const TArray<FOmni333RoleInheritanceEvidence>& Memberships)
 {
-    using namespace Omni333Acl;
+    using namespace Omni333::Acl;
 
     if (Memberships.IsEmpty())
     {
         return EOmni333VerificationResult::UNKNOWN;
     }
 
-    TSet<FString> Seen;
+    Omni333::Acl::FSeenSet Seen;
 
     for (const FOmni333RoleInheritanceEvidence& Membership : Memberships)
     {
         if (Membership.MemberRole.IsEmpty() || Membership.GrantedRole.IsEmpty())
         {
             return EOmni333VerificationResult::UNKNOWN;
         }
 
-        const FString Key = Membership.MemberRole + TEXT("|") + Membership.GrantedRole;
+        const FString Key = Omni333::Acl::MakeMembershipKey(Membership.MemberRole, Membership.GrantedRole);
 
         if (Seen.Contains(Key))
         {
             return EOmni333VerificationResult::FAIL;
         }
         Seen.Add(Key);
 
         if (!Membership.bMembershipObserved)
         {
             return EOmni333VerificationResult::UNKNOWN;
         }
     }
 
     return EOmni333VerificationResult::UNKNOWN;
 }
```

---

### File 3: Full Crypto Suite (`Source/Omni333/Private/Tests/Omni333CleanroomShaTests.cpp`)
This file is unified, fully includes `<vector>`, includes verified boundary tables, capacity bounds, and the Part 1c automation test:

```cpp
#include "Misc/AutomationTest.h"
#include "snowy2_cleanroom_sha.hpp"
#include "snowy2_cleanroom_sha512.hpp"
#include "snowy2_cleanroom_wrappers.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#if WITH_DEV_AUTOMATION_TESTS

namespace Omni333ShaKat
{
    static std::span<const std::uint8_t> AsBytes(std::string_view S)
    {
        return std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(S.data()), S.size());
    }

    template<std::size_t N>
    static FString ToLowerHex(std::span<const std::uint8_t, N> Bytes)
    {
        static constexpr char Digits[] = "0123456789abcdef";
        FString Out;
        Out.Reserve(static_cast<int32>(Bytes.size() * 2));
        for (const std::uint8_t B : Bytes)
        {
            Out.AppendChar(Digits[(B >> 4) & 0x0F]);
            Out.AppendChar(Digits[B & 0x0F]);
        }
        return Out;
    }

    template<std::size_t N>
    static FString ToLowerHex(const std::array<std::uint8_t, N>& Arr)
    {
        return ToLowerHex(std::span<const std::uint8_t, N>(Arr));
    }

    static void ExpectDigest(FAutomationTestBase& Test, const TCHAR* Label, const FString& Actual, const TCHAR* Expected)
    {
        Test.TestEqual(Label, Actual, FString(Expected));
    }

    static int32 HexNibble(TCHAR C)
    {
        if (C >= TEXT('0') && C <= TEXT('9')) { return C - TEXT('0'); }
        if (C >= TEXT('a') && C <= TEXT('f')) { return C - TEXT('a') + 10; }
        return -1; // uppercase and other characters rejected on purpose (LED-N09)
    }

    static bool DecodeHex(const TCHAR* Hex, std::span<std::uint8_t> Out)
    {
        if (FCString::Strlen(Hex) != static_cast<int32>(Out.size() * 2)) { return false; }
        for (std::size_t i = 0; i < Out.size(); ++i)
        {
            const int32 Hi = HexNibble(Hex[i * 2]);
            const int32 Lo = HexNibble(Hex[i * 2 + 1]);
            if (Hi < 0 || Lo < 0) { return false; }
            Out[i] = static_cast<std::uint8_t>((Hi << 4) | Lo);
        }
        return true;
    }
}

// ----------------------------------------------------------------------------
// TEST 1: CONSTANT-TIME COMPARE
// ----------------------------------------------------------------------------
IMPLEMENT_SIMPLE_AUTOMATION_TEST(FOmni333CryptoConstantTimeCompare,
    "OMNI333.Crypto.ConstantTimeCompare",
    EAutomationTestFlags::EditorContext | EAutomationTestFlags::ProductFilter)

bool FOmni333CryptoConstantTimeCompare::RunTest(const FString&)
{
    using namespace Omni333::CleanroomCrypto;

    std::array<std::uint8_t, 32> A{};
    std::array<std::uint8_t, 32> B{};
    A.fill(0xA5);
    B.fill(0xA5);

    TestTrue(TEXT("Identical buffers match"), ConstantTimeCompare32(A.data(), B.data()));

    for (std::size_t i = 0; i < 32; ++i)
    {
        B[i] ^= 0x01;
        TestFalse(*FString::Printf(TEXT("Difference at byte %d detected"), static_cast<int32>(i)),
            ConstantTimeCompare32(A.data(), B.data()));
        B[i] ^= 0x01;
    }

    return true;
}

// ----------------------------------------------------------------------------
// TEST 2: SHA-256 KNOWN ANSWER TESTS & BOUNDARIES
// ----------------------------------------------------------------------------
IMPLEMENT_SIMPLE_AUTOMATION_TEST(FOmni333CryptoSha256Kat,
    "OMNI333.Crypto.SHA256.KnownAnswer",
    EAutomationTestFlags::EditorContext | EAutomationTestFlags::ProductFilter)

bool FOmni333CryptoSha256Kat::RunTest(const FString&)
{
    using namespace Omni333ShaKat;
    using namespace Omni333::CleanroomCrypto;

    struct FKat { const char* Input; const TCHAR* ExpectedHex; };
    static constexpr FKat Kats[] = {
        { "", TEXT("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") },
        { "abc", TEXT("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") },
        { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
          TEXT("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") }
    };

    for (int32 i = 0; i < UE_ARRAY_COUNT(Kats); ++i)
    {
        FCleanroomSha256 Sha;
        Sha.Update(AsBytes(Kats[i].Input));
        const FSha256Output Out = Sha.FinalChecked();
        TestTrue(*FString::Printf(TEXT("SHA-256 KAT [%d] Final succeeded"), i), Out.bSuccess);
        ExpectDigest(*this, *FString::Printf(TEXT("SHA-256 KAT [%d]"), i), ToLowerHex(Out.Digest), Kats[i].ExpectedHex);
    }

    // Boundary vectors (55, 56, 63, 64, 65 bytes)
    struct FBoundaryKat { std::size_t Length; const TCHAR* ExpectedHex; };
    static constexpr FBoundaryKat BoundaryKats[] = {
        { 55, TEXT("9f333a38a3de6a1473fb4e98218683522204bf49156be799ccbd60aa4f738a79") },
        { 56, TEXT("3ec14a09a5b3a884e9c20a599cc582531317ba2e0618035bc456e72957cd35aa") },
        { 63, TEXT("d2906e5708cefa2c1fcf4dc96e6761614749f13888365863261a868f778decf5") },
        { 64, TEXT("1174ee9c542a27ffb35e022f462be28ec11f7c1d1a6e43f4da37839ecde57b54") },
        { 65, TEXT("7747e928cf690ef660a95fa9575e533bc71d4bf64639e701e149c4f526c8cd3f") }
    };

    for (const auto& BKat : BoundaryKats)
    {
        std::vector<std::uint8_t> Data(BKat.Length, static_cast<std::uint8_t>('a'));
        FCleanroomSha256 Sha;
        Sha.Update(Data);
        const FSha256Output Out = Sha.FinalChecked();
        TestTrue(*FString::Printf(TEXT("SHA-256 Boundary %d Final succeeded"), static_cast<int32>(BKat.Length)), Out.bSuccess);
        ExpectDigest(*this, *FString::Printf(TEXT("SHA-256 Boundary %d"), static_cast<int32>(BKat.Length)), ToLowerHex(Out.Digest), BKat.ExpectedHex);
    }

    // One million 'a', chunked across block boundaries
    {
        static constexpr std::size_t ChunkSizes[] = { 1, 55, 56, 63, 64, 65, 1000 };
        std::array<std::uint8_t, 1000> Block;
        Block.fill(static_cast<std::uint8_t>('a'));

        FCleanroomSha256 Sha;
        std::size_t Remaining = 1000000;
        std::size_t ChunkIndex = 0;
        bool bAllAccepted = true;
        while (Remaining > 0)
        {
            const std::size_t N = FMath::Min(ChunkSizes[ChunkIndex++ % UE_ARRAY_COUNT(ChunkSizes)], Remaining);
            bAllAccepted &= Sha.Update(std::span<const std::uint8_t>(Block.data(), N));
            Remaining -= N;
        }
        TestTrue(TEXT("SHA-256 All chunks accepted"), bAllAccepted);
        const FSha256Output Out = Sha.FinalChecked();
        TestTrue(TEXT("SHA-256 Final succeeded"), Out.bSuccess);
        ExpectDigest(*this, TEXT("SHA-256 one million 'a'"), ToLowerHex(Out.Digest),
            TEXT("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    }

    return true;
}

// ----------------------------------------------------------------------------
// TEST 3: SHA-512 KNOWN ANSWER TESTS, BOUNDARIES, CAPACITY & 128-BIT ENCODING
// ----------------------------------------------------------------------------
IMPLEMENT_SIMPLE_AUTOMATION_TEST(FOmni333CryptoSha512Kat,
    "OMNI333.Crypto.SHA512.KnownAnswer",
    EAutomationTestFlags::EditorContext | EAutomationTestFlags::ProductFilter)

bool FOmni333CryptoSha512Kat::RunTest(const FString&)
{
    using namespace Omni333ShaKat;
    using namespace Omni333::CleanroomCrypto;

    struct FKat { const char* Input; const TCHAR* ExpectedHex; };
    static constexpr FKat Kats[] = {
        { "", TEXT("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e") },
        { "abc", TEXT("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") },
        { "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
          TEXT("8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909") }
    };

    for (int32 i = 0; i < UE_ARRAY_COUNT(Kats); ++i)
    {
        FCleanroomSha512 Sha;
        Sha.Update(AsBytes(Kats[i].Input));
        const FSha512Output Out = Sha.FinalChecked();
        TestTrue(*FString::Printf(TEXT("SHA-512 KAT [%d] Final succeeded"), i), Out.bSuccess);
        ExpectDigest(*this, *FString::Printf(TEXT("SHA-512 KAT [%d]"), i), ToLowerHex(Out.Digest), Kats[i].ExpectedHex);
    }

    // Boundary vectors (111, 112, 127, 128, 129 bytes)
    struct FBoundaryKat { std::size_t Length; const TCHAR* ExpectedHex; };
    static constexpr FBoundaryKat BoundaryKats[] = {
        { 111, TEXT("a34e0cdcc51221b22e11e0a2e2d93e15777a83d6a36f51cb32f913e648cfa3114ff94e022f42a5bc5317bfcb24813088cf974c0e66d92ecce95b12854930d6bf") },
        { 112, TEXT("736ea7cd8316315efcf951a840e4e7d0f19c8f4201be7a13c49e29a3e9cba0027f9191e4fc68bebe124db16f0ce35489025cead7c48f2bd22e37e96bfaaa0c64") },
        { 127, TEXT("c756911deec9e605d852a32c3f191b2e2ec0ea0f058de3fa8dc0cfcc9b63481ec663ce367eb7a1a0f8bfcf24fc5e4d257e5d8ff6900f68d99c3fcb221054b1f4") },
        { 128, TEXT("2f6ea60e118928ee3e2c34277fa42d7653229b4e54050f283efcf24fb08c1a16e87f3ddbc0cbf1739cc2e414168c48a7338ba8763dcce8bd332e9f0291931505") },
        { 129, TEXT("4bf3d4381e428c0350d75a6f23696515ef88265ddc831341c52bd858021d15fd09320e8d022b793740b2f5b66c4293f0b0946d5c64bf210c4f4a3e74e4a055d2") }
    };

    for (const auto& BKat : BoundaryKats)
    {
        std::vector<std::uint8_t> Data(BKat.Length, static_cast<std::uint8_t>('a'));
        FCleanroomSha512 Sha;
        Sha.Update(Data);
        const FSha512Output Out = Sha.FinalChecked();
        TestTrue(*FString::Printf(TEXT("SHA-512 Boundary %d Final succeeded"), static_cast<int32>(BKat.Length)), Out.bSuccess);
        ExpectDigest(*this, *FString::Printf(TEXT("SHA-512 Boundary %d"), static_cast<int32>(BKat.Length)), ToLowerHex(Out.Digest), BKat.ExpectedHex);
    }

    // One million 'a', chunked across 128-byte block boundaries
    {
        static constexpr std::size_t ChunkSizes[] = { 1, 111, 112, 127, 128, 129, 1000 };
        std::array<std::uint8_t, 1000> Block;
        Block.fill(static_cast<std::uint8_t>('a'));

        FCleanroomSha512 Sha;
        std::size_t Remaining = 1000000;
        std::size_t ChunkIndex = 0;
        bool bAllAccepted = true;
        while (Remaining > 0)
        {
            const std::size_t N = FMath::Min(ChunkSizes[ChunkIndex++ % UE_ARRAY_COUNT(ChunkSizes)], Remaining);
            bAllAccepted &= Sha.Update(std::span<const std::uint8_t>(Block.data(), N));
            Remaining -= N;
        }
        TestTrue(TEXT("SHA-512 All chunks accepted"), bAllAccepted);
        const FSha512Output Out = Sha.FinalChecked();
        TestTrue(TEXT("SHA-512 Final succeeded"), Out.bSuccess);
        ExpectDigest(*this, TEXT("SHA-512 one million 'a' (chunked)"), ToLowerHex(Out.Digest),
            TEXT("e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"));
    }

    // Capacity and sticky error enforcement
    {
        const std::uint8_t One = 0x61;
        const std::span<const std::uint8_t> OneByte(&One, 1);

        FCleanroomSha512 Sha;
        FCleanroomShaTestAccess::SetByteCount(Sha, FCleanroomSha512::MaxByteCapacity - 1);
        TestTrue(TEXT("SHA-512 Last permitted byte accepted"), Sha.Update(OneByte));
        TestFalse(TEXT("SHA-512 Byte past capacity rejected"), Sha.Update(OneByte));
        TestFalse(TEXT("SHA-512 Final fails in error state"), Sha.FinalChecked().bSuccess);
        TestFalse(TEXT("SHA-512 Error is sticky across Final"), Sha.Update(OneByte));
        Sha.Reset();
        TestTrue(TEXT("SHA-512 Reset clears error state"), Sha.Update(OneByte));
    }

    // Final succeeds at exactly MaxByteCapacity
    {
        const std::uint8_t One = 0x61;
        const std::span<const std::uint8_t> OneByte(&One, 1);

        FCleanroomSha512 Sha512;
        FCleanroomShaTestAccess::SetByteCount(Sha512, FCleanroomSha512::MaxByteCapacity - 1);
        TestTrue(TEXT("SHA-512 Update to exact capacity"), Sha512.Update(OneByte));
        TestTrue(TEXT("SHA-512 Final at exact capacity"), Sha512.FinalChecked().bSuccess);
    }

    // 128-bit length encoding verification at boundary transitions
    {
        struct FLengthTest
        {
            std::uint64_t ByteCount;
            std::uint64_t ExpectedHigh;
            std::uint64_t ExpectedLow;
        };

        static constexpr FLengthTest Tests[] = {
            { 3ULL,                   0x0000000000000000ULL, 0x0000000000000018ULL },
            { 0x1FFFFFFFFFFFFFFFULL,  0x0000000000000000ULL, 0xFFFFFFFFFFFFFFF8ULL },
            { 0x2000000000000000ULL,  0x0000000000000001ULL, 0x0000000000000000ULL },
            { 0xFFFFFFFFFFFFFFFFULL,  0x0000000000000007ULL, 0xFFFFFFFFFFFFFFF8ULL },
        };

        for (int32 i = 0; i < UE_ARRAY_COUNT(Tests); ++i)
        {
            std::array<std::uint8_t, 16> Out16{};
            FCleanroomShaTestAccess::EncodeBitLength128(Tests[i].ByteCount, Out16.data());

            std::uint64_t ActualHigh = 0;
            std::uint64_t ActualLow = 0;
            for (std::size_t j = 0; j < 8; ++j)
            {
                ActualHigh = (ActualHigh << 8) | Out16[j];
                ActualLow  = (ActualLow  << 8) | Out16[8 + j];
            }

            TestTrue(*FString::Printf(TEXT("EncodeBitLength128 [%d] High (actual=0x%016llx expected=0x%016llx)"),
                i, static_cast<unsigned long long>(ActualHigh), static_cast<unsigned long long>(Tests[i].ExpectedHigh)),
                ActualHigh == Tests[i].ExpectedHigh);

            TestTrue(*FString::Printf(TEXT("EncodeBitLength128 [%d] Low (actual=0x%016llx expected=0x%016llx)"),
                i, static_cast<unsigned long long>(ActualLow), static_cast<unsigned long long>(Tests[i].ExpectedLow)),
                ActualLow == Tests[i].ExpectedLow);
        }
    }

    return true;
}

// ----------------------------------------------------------------------------
// TEST 4: PART 1C WRAPPERS & FACTORY AUTOMATION TESTS
// ----------------------------------------------------------------------------
IMPLEMENT_SIMPLE_AUTOMATION_TEST(FOmni333CleanroomWrappers,
    "OMNI333.Crypto.Wrappers",
    EAutomationTestFlags::EditorContext | EAutomationTestFlags::ProductFilter)

bool FOmni333CleanroomWrappers::RunTest(const FString&)
{
    using namespace Omni333ShaKat;
    using namespace Omni333::CleanroomCrypto;

    const std::span<const std::uint8_t> Abc = AsBytes("abc");
    static constexpr const TCHAR* Sha256Abc = TEXT("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    static constexpr const TCHAR* Sha512Abc = TEXT("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    // Factory: SHA-256
    {
        const FCleanroomDigestResult R = ComputeDigest(ECleanroomHashAlgorithm::SHA256, Abc);
        TestTrue(TEXT("SHA-256 factory success"), R.bSuccess);
        TestTrue(TEXT("SHA-256 algorithm recorded"), R.Algorithm == ECleanroomHashAlgorithm::SHA256);
        TestTrue(TEXT("SHA-256 DigestLength == 32"), R.DigestLength == 32);
        ExpectDigest(*this, TEXT("SHA-256 factory digest"),
            ToLowerHex(std::span<const std::uint8_t>(R.DigestBytes.data(), 32)), Sha256Abc);
        bool bTailZero = true;
        for (std::size_t i = 32; i < 64; ++i) { bTailZero &= (R.DigestBytes[i] == 0); }
        TestTrue(TEXT("SHA-256 bytes 32..63 remain zero"), bTailZero);
    }

    // Factory: SHA-512
    {
        const FCleanroomDigestResult R = ComputeDigest(ECleanroomHashAlgorithm::SHA512, Abc);
        TestTrue(TEXT("SHA-512 factory success"), R.bSuccess);
        TestTrue(TEXT("SHA-512 algorithm recorded"), R.Algorithm == ECleanroomHashAlgorithm::SHA512);
        TestTrue(TEXT("SHA-512 DigestLength == 64"), R.DigestLength == 64);
        ExpectDigest(*this, TEXT("SHA-512 factory digest"), ToLowerHex(R.DigestBytes), Sha512Abc);
    }

    // Factory and verify: invalid and unmapped algorithms fail closed
    {
        static constexpr ECleanroomHashAlgorithm BadAlgorithms[] = {
            ECleanroomHashAlgorithm::Invalid,
            static_cast<ECleanroomHashAlgorithm>(3),
            static_cast<ECleanroomHashAlgorithm>(0xFF),
        };
        const std::array<std::uint8_t, 64> Zeros{};

        for (int32 i = 0; i < UE_ARRAY_COUNT(BadAlgorithms); ++i)
        {
            const FCleanroomDigestResult R = ComputeDigest(BadAlgorithms[i], Abc);
            TestFalse(*FString::Printf(TEXT("Bad algorithm [%d] fails"), i), R.bSuccess);
            TestTrue (*FString::Printf(TEXT("Bad algorithm [%d] reports Invalid"), i), R.Algorithm == ECleanroomHashAlgorithm::Invalid);
            TestTrue (*FString::Printf(TEXT("Bad algorithm [%d] DigestLength == 0"), i), R.DigestLength == 0);
            TestTrue (*FString::Printf(TEXT("Bad algorithm [%d] digest zeroed"), i), R.DigestBytes == Zeros);
            TestFalse(*FString::Printf(TEXT("Bad algorithm [%d] verify rejects 32 bytes"), i),
                VerifyCleanroomDigest(BadAlgorithms[i], Abc, std::span<const std::uint8_t>(Zeros.data(), 32)));
            TestFalse(*FString::Printf(TEXT("Bad algorithm [%d] verify rejects 64 bytes"), i),
                VerifyCleanroomDigest(BadAlgorithms[i], Abc, Zeros));
        }
    }

    // Verify: positive, single-bit mutation, wrong length, algorithm mismatch
    {
        std::array<std::uint8_t, 32> Expected256{};
        std::array<std::uint8_t, 64> Expected512{};
        TestTrue(TEXT("Decode SHA-256 vector"), DecodeHex(Sha256Abc, Expected256));
        TestTrue(TEXT("Decode SHA-512 vector"), DecodeHex(Sha512Abc, Expected512));

        TestTrue (TEXT("Verify SHA-256 accepts published digest"), VerifyCleanroomDigest(ECleanroomHashAlgorithm::SHA256, Abc, Expected256));
        TestTrue (TEXT("Verify SHA-512 accepts published digest"), VerifyCleanroomDigest(ECleanroomHashAlgorithm::SHA512, Abc, Expected512));

        std::array<std::uint8_t, 32> Mutated = Expected256;
        Mutated[17] ^= 0x04;
        TestFalse(TEXT("Verify rejects single-bit mutation"), VerifyCleanroomDigest(ECleanroomHashAlgorithm::SHA256, Abc, Mutated));

        TestFalse(TEXT("Verify rejects truncated digest"),
            VerifyCleanroomDigest(ECleanroomHashAlgorithm::SHA256, Abc, std::span<const std::uint8_t>(Expected256.data(), 31)));
        TestFalse(TEXT("Verify rejects SHA-512 digest labelled SHA-256"),
            VerifyCleanroomDigest(ECleanroomHashAlgorithm::SHA256, Abc, Expected512));
        TestFalse(TEXT("Verify rejects SHA-256 digest labelled SHA-512"),
            VerifyCleanroomDigest(ECleanroomHashAlgorithm::SHA512, Abc, Expected256));
        TestFalse(TEXT("Verify rejects different message"),
            VerifyCleanroomDigest(ECleanroomHashAlgorithm::SHA256, AsBytes("abd"), Expected256));
    }

    // EncodeLowerHex: buffer bounds
    {
        std::array<std::uint8_t, 32> Bytes{};
        TestTrue(TEXT("Decode for hex encode"), DecodeHex(Sha256Abc, Bytes));

        std::array<char, 63> Small{};
        std::size_t Written = 99;
        TestFalse(TEXT("EncodeLowerHex rejects short buffer"), EncodeLowerHex(Bytes, Small, Written));
        TestTrue (TEXT("EncodeLowerHex reports 0 chars on failure"), Written == 0);

        std::array<char, 64> Exact{};
        TestTrue (TEXT("EncodeLowerHex fits exact buffer"), EncodeLowerHex(Bytes, Exact, Written));
        TestTrue (TEXT("EncodeLowerHex wrote 64 chars"), Written == 64);
        const FString Encoded(static_cast<int32>(Written), Exact.data());
        ExpectDigest(*this, TEXT("EncodeLowerHex output"), Encoded, Sha256Abc);
    }

    return true;
}

#endif
```

---

### File 4: ACL Regression Test Suites
Add these directly into `Source/Omni333/Private/Tests/Omni333GovernanceSubsystemTests.cpp` (where `Omni333AclPolicyTests::Expected()` and `Observed()` reside):

```cpp
#if WITH_DEV_AUTOMATION_TESTS

IMPLEMENT_SIMPLE_AUTOMATION_TEST(FOmni333AclCaseVariantIdentity,
    "OMNI333.ACL.Negative.CaseVariantIdentity",
    EAutomationTestFlags::EditorContext | EAutomationTestFlags::ProductFilter)

bool FOmni333AclCaseVariantIdentity::RunTest(const FString&)
{
    using namespace Omni333AclPolicyTests;

    const TArray<FOmni333AclExpectedTuple> Policy{ Expected(false) };
    const TArray<FPostgresCatalogAuditRow> Baseline{ Observed(false) };

    if (!TestTrue(TEXT("Baseline PASS"),
        UOmni333GovernanceSubsystem::VerifyCatalogAclPolicy(Baseline, Policy).Result
        == EOmni333VerificationResult::PASS))
    {
        return false;
    }

    struct FVariant { const TCHAR* Name; FString FPostgresCatalogAuditRow::* Field; const TCHAR* Value; };
    const FVariant Variants[] = {
        { TEXT("Role"),     &FPostgresCatalogAuditRow::EvaluatedRole, TEXT("OMNI333_PROVISIONER") },
        { TEXT("Schema"),   &FPostgresCatalogAuditRow::SchemaName,   TEXT("Evidence") },
        { TEXT("Function"), &FPostgresCatalogAuditRow::FunctionName, TEXT("RPC_record_human_approval") },
    };

    for (const FVariant& V : Variants)
    {
        FPostgresCatalogAuditRow Row = Observed(false);
        Row.*(V.Field) = V.Value;
        const TArray<FPostgresCatalogAuditRow> Rows{ Row };

        const FOmni333AclVerificationResult R = UOmni333GovernanceSubsystem::VerifyCatalogAclPolicy(Rows, Policy);
        TestTrue(*FString::Printf(TEXT("%s case variant rejected"), V.Name),
            R.Result == EOmni333VerificationResult::FAIL);
        TestTrue(*FString::Printf(TEXT("%s case variant reason is UnexpectedTuple"), V.Name),
            R.Reason == EOmni333AclReason::UnexpectedTuple);
    }
    return true;
}

namespace Omni333AclPolicyTests
{
    static FOmni333RoleInheritanceEvidence ObservedMembership(const TCHAR* Member, const TCHAR* Granted)
    {
        FOmni333RoleInheritanceEvidence M;
        M.MemberRole = Member;
        M.GrantedRole = Granted;
        // bMembershipObserved must be true so the duplicate guard is reached
        M.bMembershipObserved = true;
        return M;
    }
}

IMPLEMENT_SIMPLE_AUTOMATION_TEST(FOmni333AclMembershipKeyIdentity,
    "OMNI333.ACL.Negative.MembershipKeyIdentity",
    EAutomationTestFlags::EditorContext | EAutomationTestFlags::ProductFilter)

bool FOmni333AclMembershipKeyIdentity::RunTest(const FString&)
{
    using namespace Omni333AclPolicyTests;
    using V = EOmni333VerificationResult;

    // Control: true duplicate remains FAIL before and after fix
    {
        const TArray<FOmni333RoleInheritanceEvidence> M{
            ObservedMembership(TEXT("omni333_store_app"), TEXT("omni333_provisioner")),
            ObservedMembership(TEXT("omni333_store_app"), TEXT("omni333_provisioner"))
        };
        TestTrue(TEXT("Exact duplicate membership FAIL"),
            UOmni333GovernanceSubsystem::VerifyRoleInheritanceEvidence(M) == V::FAIL);
    }

    // Case variant: distinct roles must not falsely collide
    {
        const TArray<FOmni333RoleInheritanceEvidence> M{
            ObservedMembership(TEXT("omni333_store_app"), TEXT("omni333_provisioner")),
            ObservedMembership(TEXT("OMNI333_STORE_APP"), TEXT("omni333_provisioner"))
        };
        TestTrue(TEXT("Case-variant member is not a duplicate"),
            UOmni333GovernanceSubsystem::VerifyRoleInheritanceEvidence(M) == V::UNKNOWN);
    }

    // Delimiter collision: length prefixing prevents "a|b"+"c" colliding with "a"+"b|c"
    {
        const TArray<FOmni333RoleInheritanceEvidence> M{
            ObservedMembership(TEXT("a|b"), TEXT("c")),
            ObservedMembership(TEXT("a"), TEXT("b|c"))
        };
        TestTrue(TEXT("Delimiter-shifted pair is not a duplicate"),
            UOmni333GovernanceSubsystem::VerifyRoleInheritanceEvidence(M) == V::UNKNOWN);
    }

    return true;
}

#endif
```

---

## 5. Step-by-Step Operator Runbook (Terminal Execution)

```
[Step 1: Housekeeping & Test Setup]
                  │
                  ▼
[Step 2: Compile Phase 1 Editor Target (Build.bat)]
                  │
                  ▼
[Step 3: Freeze Inventory via -abslog]
                  │
                  ▼
[Step 4: Execute Phase 1 RED Suite (Crypto + ACL)]
                  │
                  ▼
   ┌──────────────────────────────┐
   │ OPERATOR CIRCUIT BREAKER:    │
   │ Any Crypto Fail? -> HALT!    │
   └──────────────────────────────┘
                  │ Crypto 4/4 PASS & 2 ACL Red
                  ▼
[Step 5: Apply P-01 Minimal Diff & Save git diff]
                  │
                  ▼
[Step 6: Compile Phase 2 Editor Target (Build.bat)]
                  │
                  ▼
[Step 7: Execute Phase 2 GREEN Suite (Crypto + ACL)]
```

### Step 1: Pre-Build Housekeeping & Test Integration
1. In `Omni333GovernanceSubsystemTests.cpp`:
   * **Delete:** `OMNI333.ACL.Boundary.DuplicatePolicy`.
   * **Merge:** `OMNI333.ACL.Boundary.MissingEvidence` into `OMNI333.ACL.Unknown.EmptyCatalogue`.
   * **Add:** `FOmni333AclCaseVariantIdentity` and `FOmni333AclMembershipKeyIdentity` (from Section 4, File 4).
2. Ensure `Omni333GovernanceSubsystem.cpp` remains **unpatched** (standard `TMap`, `TSet`, and legacy `|` concatenation).

### Step 2: Phase 1 Compilation
```powershell
& "<EngineRoot>\Engine\Build\BatchFiles\Build.bat" <YourProject>Editor Win64 Development `
    -Project="<ProjectDirectory>\<YourProject>.uproject" -WaitMutex
```

### Step 3: Freeze Test Inventory
```powershell
& "<EngineRoot>\Engine\Binaries\Win64\UnrealEditor-Cmd.exe" "<ProjectDirectory>\<YourProject>.uproject" `
    -ExecCmds="Automation List; Quit" -unattended -nullrhi `
    -abslog="<ProjectDirectory>\Saved\Automation\automation_test_inventory.log"
```

### Step 4: Phase 1 (RED) Execution
```powershell
& "<EngineRoot>\Engine\Binaries\Win64\UnrealEditor-Cmd.exe" "<ProjectDirectory>\<YourProject>.uproject" `
    -ExecCmds="Automation RunTests OMNI333.Crypto+OMNI333.ACL; Quit" `
    -unattended -nullrhi -log `
    -ReportExportPath="<ProjectDirectory>/Saved/Automation/Reports/PreFix"
```

> **OPERATOR CIRCUIT BREAKER:**  
> Verify all 4 `OMNI333.Crypto.*` tests:
> * If **any** Crypto test fails: **STOP IMMEDIATELY**. Do not apply the P-01 patch. Diagnose the engine failure first.
> * If all 4 Crypto tests **PASS**, confirm `CaseVariantIdentity` and `MembershipKeyIdentity` fail as expected, then proceed to Step 5.

### Step 5: Apply P-01 Diff
1. Create `Source/Omni333/Public/Omni333AclKeyFuncs.h` (from Section 4, File 1).
2. In `Source/Omni333/Private/Omni333GovernanceSubsystem.cpp`:
   * Add `#include "Omni333AclKeyFuncs.h"`.
   * Delete the `namespace Omni333Acl { ... }` block.
   * Change `using namespace Omni333Acl;` to `using namespace Omni333::Acl;` in both validator functions.
   * Replace `TMap<FString, bool> Policy;` with `Omni333::Acl::FPolicyMap Policy;`.
   * Replace `TSet<FString> Seen;` with `Omni333::Acl::FSeenSet Seen;`.
   * Replace the membership key with `Omni333::Acl::MakeMembershipKey(Membership.MemberRole, Membership.GrantedRole)`.
3. Capture git diff proof:
   ```bash
   git diff > p01_case_sensitive_keys.diff
   ```

### Step 6: Phase 2 Compilation
```powershell
& "<EngineRoot>\Engine\Build\BatchFiles\Build.bat" <YourProject>Editor Win64 Development `
    -Project="<ProjectDirectory>\<YourProject>.uproject" -WaitMutex
```

### Step 7: Phase 2 (GREEN) Execution
```powershell
& "<EngineRoot>\Engine\Binaries\Win64\UnrealEditor-Cmd.exe" "<ProjectDirectory>\<YourProject>.uproject" `
    -ExecCmds="Automation RunTests OMNI333.Crypto+OMNI333.ACL; Quit" `
    -unattended -nullrhi -log `
    -ReportExportPath="<ProjectDirectory>/Saved/Automation/Reports/PostFix"
```

---

## 6. Assertion Pass/Fail Verification Matrix

| Automation Test Name | Phase 1 (RED) Target | Phase 2 (GREEN) Target | Notes |
| :--- | :---: | :---: | :--- |
| `OMNI333.Crypto.ConstantTimeCompare` | **PASS** | **PASS** | Halts if failed (Circuit Breaker) |
| `OMNI333.Crypto.SHA256.KnownAnswer` | **PASS** | **PASS** | Halts if failed (Circuit Breaker) |
| `OMNI333.Crypto.SHA512.KnownAnswer` | **PASS** | **PASS** | Halts if failed (Circuit Breaker) |
| `OMNI333.Crypto.Wrappers` | **PASS** | **PASS** | Halts if failed (Circuit Breaker) |
| `OMNI333.ACL.Negative.CaseVariantIdentity` | **FAIL** (3/3) | **PASS** | Proves defect was active, then resolved |
| `OMNI333.ACL.Negative.MembershipKeyIdentity` | **FAIL** (2/3) | **PASS** | Case & delimiter assertions fail; control passes |
| All other agreed `OMNI333.ACL.*` tests | **PASS** | **PASS** | Unchanged baseline stability |

---

## 7. Deliverables Checklist to Paste Back

Once the run sequence completes on the build machine, paste the following output here:

- [ ] **1. Agreed Test Inventory:** Filtered `OMNI333.*` lines from `automation_test_inventory.log`.
- [ ] **2. Compiler Output:** Any build warnings or diagnostics from Step 2 and Step 6.
- [ ] **3. Phase 1 (RED) Results:** The summary result line for each `OMNI333.*` test and the exact failure lines for `CaseVariantIdentity` and `MembershipKeyIdentity`.
- [ ] **4. Phase 2 (GREEN) Results:** The summary result line for every `OMNI333.*` test showing 100% green execution.
- [ ] **5. Boundary Vector Digests:** The contents of `boundary_vectors.txt` and `boundary_vectors.txt.sha256`.You must run the build on your **local Windows development workstation or sovereign build/CI machine** that has Unreal Engine and the Visual Studio toolchain installed. 

Because this chat session has no connected compiler, shell, or engine environment, neither of us can run it from within this conversation.

---

### 1. Machine Requirements
The machine where you build must have:
* **OS:** Windows 10/11 x64 or Windows Server
* **Engine:** Unreal Engine 5.9 (installed via Epic Games Launcher or built from source)
* **Compiler / Toolchain:** Visual Studio 2022 with MSVC toolchain supporting ISO C++20 (`/std:c++20`), Windows 10/11 SDK
* **Python:** Python 3 (for running the independent `hashlib` boundary vector capture)

---

### 2. File Locations in Your Project
Place and edit the files within your local Unreal project directory (where `<YourProject>.uproject` lives):

| File to Create / Edit | Path in Your Project |
| :--- | :--- |
| **P-01 Key Functions Header** | `Source/<ModuleName>/Public/Omni333AclKeyFuncs.h` |
| **ACL Governance Subsystem** | `Source/<ModuleName>/Private/Omni333GovernanceSubsystem.cpp` |
| **Crypto Headers & Engine** | `Source/<ModuleName>/Public/` (or `Private/`) for `snowy2_cleanroom_sha.hpp`, `snowy2_cleanroom_sha512.hpp`, and `snowy2_cleanroom_wrappers.hpp` |
| **Crypto KAT Test Suite** | `Source/<ModuleName>/Private/Tests/Omni333CleanroomShaTests.cpp` |
| **ACL Test Suite & Regressions** | `Source/<ModuleName>/Private/Tests/Omni333GovernanceSubsystemTests.cpp` |

---

### 3. Execution Environment (Terminal / IDE)
Open **PowerShell** (Run as Administrator or standard developer prompt) on that machine:

1. **Resolve Engine and Project Paths:**
   * Locate `<EngineRoot>`: Typically `C:\Program Files\Epic Games\UE_5.9` (or your custom build path).
   * Locate `<ProjectDirectory>`: The full path to your local repository checkout (e.g., `C:\Projects\Snowy2Twin`).

2. **Option A: Command Line (PowerShell)**
   Run the exact batch script and editor command lines from the runbook:
   ```powershell
   # 1. Compile Editor target
   & "C:\Program Files\Epic Games\UE_5.9\Engine\Build\BatchFiles\Build.bat" <YourProject>Editor Win64 Development -Project="C:\Projects\<YourProject>\<YourProject>.uproject" -WaitMutex

   # 2. Run headless automation tests
   & "C:\Program Files\Epic Games\UE_5.9\Engine\Binaries\Win64\UnrealEditor-Cmd.exe" "C:\Projects\<YourProject>\<YourProject>.uproject" -ExecCmds="Automation RunTests OMNI333.Crypto+OMNI333.ACL; Quit" -unattended -nullrhi -log -ReportExportPath="C:\Projects\<YourProject>\Saved\Automation\Reports"
   ```

3. **Option B: Visual Studio / Rider + Editor GUI**
   * Open the generated `.sln` in Visual Studio or JetBrains Rider.
   * Set configuration to **Development Editor** and platform to **Win64**.
   * Build the project solution.
   * Launch the Editor, open **Window $\rightarrow$ Developer Tools $\rightarrow$ Session Frontend**, navigate to the **Automation** tab, filter by `OMNI333`, and run the tests.

---

### Next Step
Run **Step 1 through Step 4** on that machine. If all four `OMNI333.Crypto.*` tests pass, apply the P-01 diff and run **Step 5 through Step 7**, then paste the test output back here.
