export interface Snowy2PlaneStatus {
  plane: 'PLANE_A' | 'PLANE_B' | 'PLANE_C' | 'PLANE_D';
  name: string;
  technology: string;
  executionState: 'RECONCILED_UNCOMPILED' | 'NOT_EXECUTED' | 'BLOCKED_FAIL_CLOSED' | 'UNDEFINED_IN_SPEC';
  productionAuthority: false;
  keyFindings: string[];
}

export interface Snowy2HardeningChecklistItem {
  id: string;
  area: string;
  status: 'RECONCILED_IN_SPEC' | 'REQUIRED_IN_SECTION_2_7' | 'CONFLICT_FLAGGED' | 'OPEN_HUMAN_ACTION';
  summary: string;
}

export interface Snowy2SourceArtifact {
  id: string;
  fileName: string;
  path: string;
  language: 'cpp' | 'csharp' | 'markdown';
  compileStatus: 'RECONCILED_UNCOMPILED';
  notes: string;
  content: string;
}

export interface Snowy2CanonicalCheckResult {
  utf8Valid: boolean;
  utf8Reason: string;
  utf8ByteLength: number;
  boardPackValid: boolean;
  boardPackReason: string;
  kirschDisplacementMeters: number;
  kirschDisplacementMicrons: number;
  estimatedOverburdenDepthMinM: number;
  estimatedOverburdenDepthMaxM: number;
  deepTunnelAssumptionHolds: boolean;
  noiseWarning: string;
}

export const SNOWY2_METADATA = {
  workstream: 'ISOLATED_UE5_SIMULATION',
  isolationPolicy: 'Strictly isolated from core OMNI-333 Step 12 counts (70 SEC / 18 AU / 47 CAB / 48 Postman / 55 IR / 256 Sentry / 113 Notion).',
  overallStatus: 'RECONCILED_UNCOMPILED',
  approvalAuthority: 'HUMAN_CAB_ONLY',
  releaseState: 'NO_GO_FOR_PRODUCTION',
  modelAuthority: 0.0,
  databaseWriteAuthority: 0.0,
  postmanJsPolicy: 'ZERO_JAVASCRIPT_ENFORCED — External TypeScript/Python runners required for Plane C execution.',
  credentialsStatus: 'EMPTY_NOT_FABRICATED (SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY, AUTH_BEARER_TOKEN must be supplied by a human operator)',
} as const;

export const SNOWY2_PLANES: Snowy2PlaneStatus[] = [
  {
    plane: 'PLANE_A',
    name: 'Plane A — UE 5.9 Native C++ Sovereign Twin',
    technology: 'Unreal Engine 5.9 C++20 · OpenSSL (Private) · Ed25519 · Catch2',
    executionState: 'RECONCILED_UNCOMPILED',
    productionAuthority: false,
    keyFindings: [
      'OpenSSL headers moved out of Snowy2Crypto.h into Snowy2Crypto.cpp and linked privately in Snowy2Twin.Build.cs.',
      'Deprecated C++20 volatile Diff |= replaced with OpenSSL CRYPTO_memcmp inside ConstantTimeEquals.',
      'Wire domain tags converted from static const FString to inline constexpr ANSICHAR UTF-8 literals.',
      'FCanonicalWriter enforces explicit length FTCHARToUTF8, NUL & lone UTF-16 surrogate pre-scan, 1 MiB / 64 KiB caps, and single-shot bFinished sealing.',
      'BuildBoardPackBytes enforces Withheld <-> 0-byte signatory digest and non-Withheld <-> 32-byte digest with Blob() framing on both paths.',
      'Not compiled with UBT or executed against Catch2 in this web workspace.',
    ],
  },
  {
    plane: 'PLANE_B',
    name: 'Plane B — Supabase / PostgreSQL Hardening DDL',
    technology: 'PostgreSQL · RLS / FORCE RLS · SECURITY DEFINER audit · RPCs',
    executionState: 'NOT_EXECUTED',
    productionAuthority: false,
    keyFindings: [
      'omni333_hardening.sql DDL (truncate veto trigger, search_path pinning, explicit GRANT/REVOKE) must be applied by a human DB admin.',
      'No automated DDL or database writes are permitted (databaseWriteAuthority: 0.0).',
      'Project ref remains unverified in this workspace; no live SQL executed.',
    ],
  },
  {
    plane: 'PLANE_C',
    name: 'Plane C — Postman Execution Harness (6 Requests incl. AT-07)',
    technology: 'HTTPS TLS 1.3 Only · External TypeScript/Python Runner Required',
    executionState: 'BLOCKED_FAIL_CLOSED',
    productionAuthority: false,
    keyFindings: [
      'Contains 01_Ingest_Evidence_Event_Positive, 02_Verify_Qubit_Signature_Authenticated, 03_Submit_CAB_Vote_Positive, 04_Tampered_Signature (AT-01), 05_Stale_Sequence (AT-06), and 06_Ingest_Evidence_Sequence_Gap (AT-07: submits N+2 with valid signature/hash_prev, asserts HTTP 400 SEQUENCE_GAP_REJECTED and unchanged pointer).',
      'CRYPTOGRAPHIC AUDIT FINDING: Real Ed25519 derivation verified only 2 of 8 spec key pairs (ROOT_KEY_01, KEY_AUDITOR_01) match their listed public keys; 6 seeds mismatch. Request 01 signature e5564300... verifies over empty bytes (""), not EV-000001.',
      'POLICY CONFLICT FLAGGED: Pasted Postman spec referenced JS pre-request/test scripts, which conflict with OMNI-333 Zero-JavaScript Postman policy. Move signing/hash assertions to external TypeScript/Python runners.',
      'Three credential JWT variables (SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY, AUTH_BEARER_TOKEN) remain intentionally empty and SUPABASE_URL still references placeholder project ref (a116048c-...supabase.co); zero credentials fabricated and zero requests executed.',
    ],
  },
  {
    plane: 'PLANE_D',
    name: 'Plane D — Wolfram Golden-Vector & Ed25519 Parity Verifier',
    technology: 'Live Node.js node:crypto + BigInt Ed25519/SHA-256 · Wolfram Language Export',
    executionState: 'UNDEFINED_IN_SPEC',
    productionAuthority: false,
    keyFindings: [
      'Local server-side cryptographic parity verifier (POST /api/snowy2/wolfram-verify) computes canonical RG-043 Board-Pack wire bytes, real SHA-256 digests, FDateTime::GetTicks(), N1 torsion checks, and 8-key Ed25519 seed-vs-pubkey parity.',
      'Remote Wolfram Cloud / v2/query API remains unexecuted pending human WOLFRAM_APP_ID configuration and contract definition; copy-ready Wolfram Language expressions are provided for independent cross-checking.',
    ],
  },
];

export const SNOWY2_HARDENING_CHECKLIST: Snowy2HardeningChecklistItem[] = [
  {
    id: 'S2-01',
    area: 'Snowy2Crypto.h / .cpp / Build.cs',
    status: 'RECONCILED_IN_SPEC',
    summary: 'OpenSSL headers removed from public header, wrapped in THIRD_PARTY_INCLUDES_START/END in .cpp, and added to PrivateDependencyModuleNames.',
  },
  {
    id: 'S2-02',
    area: 'ConstantTimeEquals (C++20)',
    status: 'RECONCILED_IN_SPEC',
    summary: 'Replaced deprecated volatile Diff |= with OpenSSL CRYPTO_memcmp for C++20 / Clang -Wdeprecated-volatile cleanliness.',
  },
  {
    id: 'S2-03',
    area: 'Domain Separation Tags',
    status: 'RECONCILED_IN_SPEC',
    summary: 'Converted static const FString tags to inline constexpr ANSICHAR[] literals passed as FAnsiStringView and length-prefixed.',
  },
  {
    id: 'S2-04',
    area: 'BuildBoardPackBytes Framing',
    status: 'RECONCILED_IN_SPEC',
    summary: 'Withheld requires 0-byte SignatorySetDigest; non-Withheld requires 32-byte digest; EvidenceDigest always 32 bytes; Blob() used on both paths.',
  },
  {
    id: 'S2-05',
    area: 'Blueprint Immutability & Category',
    status: 'RECONCILED_IN_SPEC',
    summary: 'All signed/governance fields use VisibleAnywhere, BlueprintReadOnly with Category = "Snowy2|Governance". HolderId excluded from Blueprint.',
  },
  {
    id: 'S2-06',
    area: 'Fail-Closed Defaults & Interval Ordering',
    status: 'RECONCILED_IN_SPEC',
    summary: 'Explicit None = 0 defaults on EOperationalPlane and ESnowy2EvidenceEventKind; NextReviewDateUtc > ResolutionDateUtc and ExpiryTimestampUtc > GrantTimestampUtc enforced.',
  },
  {
    id: 'S2-07',
    area: 'Reviewer Pseudonym Privacy',
    status: 'RECONCILED_IN_SPEC',
    summary: 'Use externally keyed HMAC-SHA-256 over UTF-8 reviewer name rather than unsalted SHA-256 to prevent dictionary reversal.',
  },
  {
    id: 'S2-08',
    area: 'FCanonicalWriter / Reader Parity',
    status: 'RECONCILED_IN_SPEC',
    summary: 'Explicit FTCHARToUTF8(*S, S.Len()), NUL + lone surrogate pre-scan, 1 MiB blob / 64 KiB UTF-8 caps, single-shot bFinished seal, and BOM rejected at index 0.',
  },
  {
    id: 'S2-09',
    area: 'FSnowy2LedgerCore SOD & Strict Reader',
    status: 'REQUIRED_IN_SECTION_2_7',
    summary: 'Section 2.7 must verify KeyId->HolderId distinctness (CAB-SOD-*), reject plain EvidenceEvent entries with EventKind == ContradictionResolution, enforce Remaining() == 0 on decode, and ordinal-sort FSnowy2HolderSet bytes.',
  },
  {
    id: 'S2-10',
    area: 'Kirsch Elastic Assumption (2.1)',
    status: 'OPEN_HUMAN_ACTION',
    summary: 'With P0 = 142,850 Pa, R = 4.5 m, nu = 0.22, E = 25 GPa: ur ≈ 31.37 um. Verify transducer noise floor and confirm overburden depth (5-7 m implied < 2R breaks deep-tunnel hydrostatic assumption).',
  },
  {
    id: 'S2-11',
    area: 'Plane C Zero-JS Policy Conflict',
    status: 'CONFLICT_FLAGGED',
    summary: 'Embedded Postman JS pre-request/test scripts conflict with OMNI-333 Zero-JS Postman policy. Replace with external TypeScript/Python verification scripts over HTTPS TLS 1.3.',
  },
  {
    id: 'S2-12',
    area: 'Plane D Wolfram Contract',
    status: 'OPEN_HUMAN_ACTION',
    summary: 'No Wolfram task, API endpoint, or verification equation was defined in the submitted specification body.',
  },
];

export const SNOWY2_SOURCE_ARTIFACTS: Snowy2SourceArtifact[] = [
  {
    id: 'crypto-h',
    fileName: 'Snowy2Crypto.h',
    path: 'Source/Snowy2Twin/Public/Snowy2Crypto.h',
    language: 'cpp',
    compileStatus: 'RECONCILED_UNCOMPILED',
    notes: 'Zero OpenSSL includes in the public header so downstream and test modules stay decoupled.',
    content: `#pragma once

#include "CoreMinimal.h"

namespace Snowy2Crypto
{
\tstruct SNOWY2TWIN_API FSha256Digest
\t{
\t\tstatic constexpr int32 SizeBytes = 32;
\t\tuint8 Bytes[SizeBytes] = {};

\t\tbool operator==(const FSha256Digest& Other) const
\t\t{
\t\t\treturn FMemory::Memcmp(Bytes, Other.Bytes, SizeBytes) == 0;
\t\t}
\t};

\tSNOWY2TWIN_API bool ConstantTimeEquals(TArrayView<const uint8> A, TArrayView<const uint8> B);
\tSNOWY2TWIN_API bool ComputeSha256(TArrayView<const uint8> Data, FSha256Digest& OutDigest);
\tSNOWY2TWIN_API bool ComputeHmacSha256(TArrayView<const uint8> Key, TArrayView<const uint8> Utf8Message, FSha256Digest& OutMac);
\tSNOWY2TWIN_API bool IsAcceptableEd25519PublicKey(TArrayView<const uint8> PublicKey32);
\tSNOWY2TWIN_API bool VerifyEd25519(
\t\tTArrayView<const uint8> PublicKey32,
\t\tTArrayView<const uint8> Message,
\t\tTArrayView<const uint8> Signature64);
}`,
  },
  {
    id: 'crypto-cpp',
    fileName: 'Snowy2Crypto.cpp',
    path: 'Source/Snowy2Twin/Private/Snowy2Crypto.cpp',
    language: 'cpp',
    compileStatus: 'RECONCILED_UNCOMPILED',
    notes: 'OpenSSL headers isolated inside THIRD_PARTY_INCLUDES_START/END; uses CRYPTO_memcmp for C++20-clean constant-time comparison.',
    content: `#include "Snowy2Crypto.h"

THIRD_PARTY_INCLUDES_START
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
THIRD_PARTY_INCLUDES_END

namespace Snowy2Crypto
{
\tbool ConstantTimeEquals(TArrayView<const uint8> A, TArrayView<const uint8> B)
\t{
\t\tif (A.Num() != B.Num())
\t\t{
\t\t\treturn false;
\t\t}
\t\tif (A.Num() == 0)
\t\t{
\t\t\treturn true;
\t\t}
\t\treturn CRYPTO_memcmp(A.GetData(), B.GetData(), static_cast<size_t>(A.Num())) == 0;
\t}

\tbool ComputeSha256(TArrayView<const uint8> Data, FSha256Digest& OutDigest)
\t{
\t\tunsigned int OutLen = 0;
\t\tconst int Ok = EVP_Digest(
\t\t\tData.GetData(),
\t\t\tstatic_cast<size_t>(Data.Num()),
\t\t\tOutDigest.Bytes,
\t\t\t&OutLen,
\t\t\tEVP_sha256(),
\t\t\tnullptr);
\t\treturn Ok == 1 && OutLen == static_cast<unsigned int>(FSha256Digest::SizeBytes);
\t}

\tbool ComputeHmacSha256(TArrayView<const uint8> Key, TArrayView<const uint8> Utf8Message, FSha256Digest& OutMac)
\t{
\t\tif (Key.Num() == 0)
\t\t{
\t\t\treturn false;
\t\t}
\t\tunsigned int OutLen = 0;
\t\tunsigned char* Result = HMAC(
\t\t\tEVP_sha256(),
\t\t\tKey.GetData(),
\t\t\tKey.Num(),
\t\t\tUtf8Message.GetData(),
\t\t\tstatic_cast<size_t>(Utf8Message.Num()),
\t\t\tOutMac.Bytes,
\t\t\t&OutLen);
\t\treturn Result != nullptr && OutLen == static_cast<unsigned int>(FSha256Digest::SizeBytes);
\t}

\tbool VerifyEd25519(
\t\tTArrayView<const uint8> PublicKey32,
\t\tTArrayView<const uint8> Message,
\t\tTArrayView<const uint8> Signature64)
\t{
\t\tif (PublicKey32.Num() != 32 || Signature64.Num() != 64 || !IsAcceptableEd25519PublicKey(PublicKey32))
\t\t{
\t\t\treturn false;
\t\t}
\t\tEVP_PKEY* Pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, PublicKey32.GetData(), 32);
\t\tif (!Pkey)
\t\t{
\t\t\treturn false;
\t\t}
\t\tEVP_MD_CTX* Ctx = EVP_MD_CTX_new();
\t\tbool bValid = false;
\t\tif (Ctx && EVP_DigestVerifyInit(Ctx, nullptr, nullptr, nullptr, Pkey) == 1)
\t\t{
\t\t\tbValid = EVP_DigestVerify(
\t\t\t\tCtx,
\t\t\t\tSignature64.GetData(),
\t\t\t\tstatic_cast<size_t>(Signature64.Num()),
\t\t\t\tMessage.GetData(),
\t\t\t\tstatic_cast<size_t>(Message.Num())) == 1;
\t\t}
\t\tEVP_MD_CTX_free(Ctx);
\t\tEVP_PKEY_free(Pkey);
\t\treturn bValid;
\t}
}`,
  },
  {
    id: 'build-cs',
    fileName: 'Snowy2Twin.Build.cs',
    path: 'Source/Snowy2Twin/Snowy2Twin.Build.cs',
    language: 'csharp',
    compileStatus: 'RECONCILED_UNCOMPILED',
    notes: 'OpenSSL declared strictly as a private module dependency.',
    content: `using UnrealBuildTool;

public class Snowy2Twin : ModuleRules
{
\tpublic Snowy2Twin(ReadOnlyTargetRules Target) : base(Target)
\t{
\t\tPCHUsage = PCHUsageMode.UseExplicitOrSharedPCHs;

\t\tPublicDependencyModuleNames.AddRange(new string[]
\t\t{
\t\t\t"Core",
\t\t\t"CoreUObject",
\t\t\t"Engine"
\t\t});

\t\t// OpenSSL is intentionally private: Snowy2Crypto.h exposes zero OpenSSL types.
\t\tPrivateDependencyModuleNames.AddRange(new string[]
\t\t{
\t\t\t"OpenSSL"
\t\t});
\t}
}`,
  },
  {
    id: 'canonical-rules',
    fileName: 'Section2_7_LedgerCore_Invariants.md',
    path: 'Docs/Snowy2Twin/Section2_7_LedgerCore_Invariants.md',
    language: 'markdown',
    compileStatus: 'RECONCILED_UNCOMPILED',
    notes: 'Contract requirements that must be enforced inside FSnowy2LedgerCore & USnowy2DigitalTwinSubsystem before UBT/Catch2 sign-off.',
    content: `# Snowy 2.0 Section 2.7 — Required Ledger Core & Subsystem Invariants

Status: RECONCILED_UNCOMPILED | Approval: HUMAN_CAB_ONLY | Release: NO_GO_FOR_PRODUCTION

1. **Key-to-Holder Separation of Duties (CAB-SOD-*)**
   - Structural \`KeyId != KeyId\` checks are insufficient against key rotation by one person.
   - Resolve every \`KeyId\` through the authoritative key registry and compare physical \`HolderId\` strings:
     - \`FSnowy2ContradictionResolution\`: reject if \`PrimaryHolderId.Equals(SecondaryHolderId)\`.
     - \`FSnowy2BoardResolution\`: reject if \`ChairHolderId.Equals(SecretaryHolderId)\`.
     - Release signatories: verify unique \`HolderId\` per required role slot dynamically at gate evaluation time (never trust a cached boolean flag).

2. **Contradiction Resolution Event Isolation**
   - Assert \`Event.EventKind == ESnowy2EvidenceEventKind::ContradictionResolution\`.
   - Assert \`Event.KeyId.Equals(PrimaryKeyId, ESearchCase::CaseSensitive)\`.
   - Reject any plain \`FSnowy2EvidenceEvent\` ledger entry whose \`EventKind == ContradictionResolution\`.

3. **Strict Canonical Decoding**
   - After decoding the final field of any record, require \`Reader.Remaining() == 0\`.
   - Reject trailing bytes so two distinct byte strings can never decode to the same record.

4. **Canonical Holder Set Ordering**
   - Whenever \`FSnowy2HolderSet\` feeds into \`SignatorySetDigest\`, sort entries by ordinal UTF-8 byte order before serialization (never iterate \`TSet\` directly).

5. **Constant-Time Pack Digest Check**
   - Route M1 \`BoardPackDigest\` comparisons through \`Snowy2Crypto::ConstantTimeEquals\`.

6. **Reviewer Pseudonym Protection**
   - Hash UTF-8 reviewer names using externally keyed \`ComputeHmacSha256\` rather than unsalted SHA-256.

7. **Time Encoding Parity**
   - Pin \`FDateTime::GetTicks()\` (100 ns ticks since 0001-01-01 UTC) in both the UE twin and external golden-vector generators.

8. **Open Items Before Compilation**
   - Supply full \`IsAcceptableEd25519PublicKey\` body (already validated conceptually against small-order points), \`FSnowy2LedgerCore.cpp\`, \`USnowy2DigitalTwinSubsystem\`, and test \`.Target.cs\`.
   - Verify OpenSSL >= 1.1.1 under \`Engine/Source/ThirdParty/OpenSSL\`.`,
  },
];

/**
 * Pure TypeScript equivalent of Snowy2Internal::ValidateCanonicalUtf8 +
 * FCanonicalWriter::String pre-scan (NUL & lone UTF-16 surrogate checks).
 */
export function validateSnowy2CanonicalString(input: string): {
  valid: boolean;
  reason: string;
  utf8ByteLength: number;
} {
  // Pre-scan UTF-16 code units for NUL and lone surrogates before encoding
  for (let i = 0; i < input.length; i++) {
    const cu = input.charCodeAt(i);
    if (cu === 0x0000) {
      return {
        valid: false,
        reason: `REJECTED: Embedded NUL (U+0000) detected at UTF-16 offset ${i}.`,
        utf8ByteLength: 0,
      };
    }
    if (cu >= 0xd800 && cu <= 0xdbff) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        return {
          valid: false,
          reason: `REJECTED: Unpaired high UTF-16 surrogate (0x${cu.toString(16)}) at offset ${i}.`,
          utf8ByteLength: 0,
        };
      }
      i += 1;
    } else if (cu >= 0xdc00 && cu <= 0xdfff) {
      return {
        valid: false,
        reason: `REJECTED: Unpaired low UTF-16 surrogate (0x${cu.toString(16)}) at offset ${i}.`,
        utf8ByteLength: 0,
      };
    }
  }

  const bytes = new TextEncoder().encode(input);
  if (bytes.length > 64 * 1024) {
    return {
      valid: false,
      reason: `REJECTED: UTF-8 byte length (${bytes.length}) exceeds 65,536-byte canonical cap.`,
      utf8ByteLength: bytes.length,
    };
  }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return {
      valid: false,
      reason: 'REJECTED: Leading UTF-8 BOM (0xEF 0xBB 0xBF) is prohibited at index 0.',
      utf8ByteLength: bytes.length,
    };
  }
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0x00 || bytes[i] === 0x0d) {
      return {
        valid: false,
        reason: `REJECTED: Forbidden control byte 0x${bytes[i].toString(16).padStart(2, '0')} at byte offset ${i}.`,
        utf8ByteLength: bytes.length,
      };
    }
  }
  return {
    valid: true,
    reason: 'VALID: Passed UTF-16 surrogate/NUL pre-scan, 64 KiB cap, BOM check, and CR/NUL byte filter.',
    utf8ByteLength: bytes.length,
  };
}

export function validateBoardPackPairing(
  decision: 'Withheld' | 'ApprovedWithQualifications' | 'Approved',
  evidenceDigestHex: string,
  signatorySetDigestHex: string,
): { valid: boolean; reason: string } {
  const isHex32 = (s: string) => /^[0-9a-fA-F]{64}$/.test(s.trim());
  const sigTrim = signatorySetDigestHex.trim();

  if (!isHex32(evidenceDigestHex)) {
    return {
      valid: false,
      reason: 'REJECTED: EvidenceDigest must always be exactly 32 bytes (64 hex chars).',
    };
  }
  if (decision === 'Withheld') {
    if (sigTrim.length !== 0) {
      return {
        valid: false,
        reason: 'REJECTED: ProposedDecision == Withheld requires an empty (0-byte) SignatorySetDigest.',
      };
    }
    return {
      valid: true,
      reason: 'VALID: Withheld pairing (32-byte EvidenceDigest, 0-byte length-prefixed SignatorySetDigest).',
    };
  }
  if (!isHex32(sigTrim)) {
    return {
      valid: false,
      reason: `REJECTED: ProposedDecision == ${decision} requires a 32-byte (64 hex char) SignatorySetDigest.`,
    };
  }
  return {
    valid: true,
    reason: `VALID: ${decision} pairing (32-byte EvidenceDigest, 32-byte length-prefixed SignatorySetDigest).`,
  };
}

/**
 * Pure elastic Kirsch radial displacement sanity check:
 * u_r = P0 * R * (1 + nu) / E
 */
export function evaluateKirschSanity(
  p0Pa = 142850,
  radiusM = 4.5,
  poissonNu = 0.22,
  youngsModulusPa = 25e9,
): {
  displacementMeters: number;
  displacementMicrons: number;
  overburdenMinM: number;
  overburdenMaxM: number;
  deepTunnelAssumptionHolds: boolean;
  noiseWarning: string;
} {
  const displacementMeters = (p0Pa * radiusM * (1 + poissonNu)) / youngsModulusPa;
  const displacementMicrons = displacementMeters * 1e6;
  // Typical rock unit weights: 20 to 28 kN/m^3
  const overburdenMinM = p0Pa / 28000;
  const overburdenMaxM = p0Pa / 20000;
  const deepTunnelAssumptionHolds = overburdenMinM >= 2 * radiusM;
  const noiseWarning =
    displacementMicrons < 100
      ? `Displacements (~${displacementMicrons.toFixed(2)} um) are comparable to typical strain-gauge/transducer noise; calibrate tolerances carefully.`
      : `Displacement (~${displacementMicrons.toFixed(2)} um) is well above typical tens-of-microns transducer noise floor.`;

  return {
    displacementMeters,
    displacementMicrons,
    overburdenMinM,
    overburdenMaxM,
    deepTunnelAssumptionHolds,
    noiseWarning,
  };
}
