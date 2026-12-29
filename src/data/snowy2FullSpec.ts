import type { Snowy2SourceArtifact } from './snowy2Spec.ts';

export interface Snowy2GateStep {
  order: number;
  gateId: string;
  check: string;
  failureReason: string;
}

export interface Snowy2EnvVarSpec {
  name: string;
  group: 'TRANSPORT' | 'AUTH_SECRET' | 'LEDGER_STATE' | 'RFC8032_PUBKEY' | 'RFC8032_SEED';
  type: 'default' | 'secret';
  status: 'EMPTY_HUMAN_REQUIRED' | 'PLACEHOLDER_UNVERIFIED' | 'SPEC_HASH_VECTOR' | 'CONFIGURED_TEST_VECTOR';
  valueDisplay: string;
  note: string;
}

export interface Snowy2PlaneCRequest {
  id: string;
  name: string;
  method: 'POST';
  path: string;
  authMode: 'SERVICE_ROLE' | 'ANON_PLUS_CAB_BEARER';
  expectedStatus: string;
  expectedErrorCode?: string;
  category: 'POSITIVE' | 'NEGATIVE_AT';
  summary: string;
  scriptPolicyNote: string;
}

export interface Snowy2RegressionRow {
  id: string;
  category:
    | 'Board Adoption'
    | 'Board Authority'
    | 'Live Ops Ceiling'
    | 'Signatory Gating'
    | 'Separation of Duty'
    | 'Diagnostics'
    | 'Invariant Decoupling'
    | 'Canonical Wire'
    | 'Golden Vector'
    | 'Clearance Ingestion'
    | 'Clearance Lifecycle'
    | 'Clearance Decoupling'
    | 'Clearance Dispatch'
    | 'Negative Testing';
  condition: string;
  expectedAssertion: string;
}

export interface Snowy2WolframExpression {
  id: string;
  title: string;
  purpose: string;
  wolframCode: string;
}

export const SNOWY2_GATE_STEPS_14: Snowy2GateStep[] = [
  { order: 1, gateId: 'G13', check: 'Prerequisite Gate Initialization', failureReason: 'PrerequisiteG13Failed' },
  { order: 2, gateId: 'TIME', check: 'Trusted Time Anchor Check (non-zero & non-lapsed)', failureReason: 'TimeUnanchored' },
  { order: 3, gateId: 'DEPLOY', check: 'Root Deployment Manifest Validity (ValidFrom <= TrustedTime < ValidUntil)', failureReason: 'DeploymentExpired' },
  { order: 4, gateId: 'FRESH', check: 'Ledger Freshness (Latest Checkpoint <= 15 minutes old)', failureReason: 'LedgerNotFresh' },
  { order: 5, gateId: 'QUAR', check: 'Quarantine State inactive for ActiveEpoch', failureReason: 'QuarantineActive' },
  { order: 6, gateId: 'G6', check: 'Board decision == Adopted & TrustedTime < BoardNextReviewUtc (<= 90 days)', failureReason: 'BoardPackNotAdopted' },
  { order: 7, gateId: 'M1', check: 'Board Pack Invariant (ConstantTimeEquals adopted vs recomputed digest)', failureReason: 'BoardPackMismatch' },
  { order: 8, gateId: 'M2', check: 'Officer Re-verification (ROLE-BOARD-CHAIR / ROLE-COMPANY-SECRETARY & physical HolderIds)', failureReason: 'BoardAuthorityInvalid' },
  { order: 9, gateId: 'OPS', check: 'Live Ops Ceilings (WHS Compliant, Env Breach Mask 0, SOCI Cyber None, OT Zone Approved)', failureReason: 'WhsNonCompliant / EnvironmentalEscalationActive / CyberIncidentActive / OtZoneNotApproved' },
  { order: 10, gateId: 'SIG4', check: 'Four Signatory Execution Slots (distinct HolderIds R8, valid window, CurrentEvidenceDigest)', failureReason: 'SignatoriesIncompleteOrStale / SodSignatoryConflict' },
  { order: 11, gateId: 'CAB-SOD', check: 'Separation of Duties (01: Core.GetHolderIds, 02: QuarantineControllerHolders, 03: Chair/Secretary)', failureReason: 'SodEvidenceConflict / SodQuarantineController / SodBoardOfficerConflict' },
  { order: 12, gateId: 'G1', check: 'Signatory Veto (minimum SignedDecision != Withheld)', failureReason: 'SignatoryVeto' },
  { order: 13, gateId: 'G5', check: 'Registry Digest Stability (current matches composition digest)', failureReason: 'RegistryDigestMismatch' },
  { order: 14, gateId: 'DISP', check: 'Final Statutory Disposition == ReleaseEligible', failureReason: 'DispositionNotEligible' },
];

export const SNOWY2_INGEST_CLEARANCE_RULES = [
  'Issuer Key: Must hold ROLE-SECURITY-OFFICER (ROLE-BOARD-CHAIR is rejected fail-closed).',
  'Target Plane: RestrictedOperational / SovereignControl only; PublicTransparency and None are rejected.',
  'Prerequisites: S1 and S9 enforced (grant duration strictly capped at <= 8 hours).',
  'Anti-Replay: Strictly monotonic GrantSequence and forward-progressing GrantTimestampUtc.',
  'Active Consumption: HasConfirmedClearance re-verifies officer tenure, deployment window, and registry rotation revocation on every call (never relies on a sticky boolean).',
  'Event Dispatch: Wrapped in TWeakObjectPtr<USnowy2DigitalTwinSubsystem> with diagnostic sanitization before broadcast.',
];

export const SNOWY2_PLANE_B_CATALOG = {
  activeTable: 'omni333.evidence_ledger',
  legacyDeprecatedTable: 'omni333.omni333_evidence_ledger',
  rlsStatus: 'ENABLED AND FORCED',
  owner: 'postgres',
  grants: 'service_role: SELECT, INSERT (direct DML denied to all client roles)',
  constraints: ['PRIMARY KEY (ledger_id)', 'UNIQUE (event_id)', 'CHECK (hash_self IS DISTINCT FROM hash_prev)'],
  triggers: [
    'trg_chain_evidence_ledger',
    'trg_enforce_hash_format_evidence_ledger',
    'trg_veto_ledger_delete',
    'trg_veto_ledger_update',
    'trg_bone_lock_evidence_ledger',
    'trg_cdc_sync_evidence_ledger',
  ],
  ddlExecutionState: 'NOT_EXECUTED — HUMAN DB ADMIN REQUIRED',
};

export const SNOWY2_HARDENING_SQL = `=== START DDL: omni333_hardening.sql ===
-- STATUS: NOT_EXECUTED | REQUIRES HUMAN DB ADMINISTRATOR IN SUPABASE SQL EDITOR
-- AUTHORITY: HUMAN_CAB_ONLY | databaseWriteAuthority: 0.0

CREATE OR REPLACE FUNCTION omni333.fn_veto_truncate()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION 'OMNI-333 VETO: TRUNCATE is strictly prohibited on sovereign governance ledgers.'
        USING ERRCODE = '55000';
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_block_truncate_canonical ON omni333.evidence_ledger;
CREATE TRIGGER trg_block_truncate_canonical
BEFORE TRUNCATE ON omni333.evidence_ledger
FOR EACH STATEMENT
EXECUTE FUNCTION omni333.fn_veto_truncate();

ALTER TRIGGER trg_block_truncate_canonical ON omni333.evidence_ledger ENABLE ALWAYS;

REVOKE TRUNCATE ON omni333.evidence_ledger FROM PUBLIC, anon, authenticated, service_role;

ALTER TABLE omni333.evidence_ledger
    DROP CONSTRAINT IF EXISTS chk_omni333_sequence_positive;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'omni333'
          AND table_name = 'evidence_ledger'
          AND column_name = 'sequence_num'
    ) THEN
        ALTER TABLE omni333.evidence_ledger
            ADD CONSTRAINT chk_omni333_sequence_positive CHECK (sequence_num > 0);
    END IF;
END $$;

ALTER FUNCTION sanctuary_integration.verify_qubit_signature(uuid, text, text)
    SET search_path = 'pg_catalog', 'private';
REVOKE EXECUTE ON FUNCTION sanctuary_integration.verify_qubit_signature(uuid, text, text)
    FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION sanctuary_integration.verify_qubit_signature(uuid, text, text)
    TO authenticated, service_role;

ALTER FUNCTION omni333.record_evidence(uuid, text, text, character)
    SET search_path = 'omni333', 'pg_catalog';
REVOKE EXECUTE ON FUNCTION omni333.record_evidence(uuid, text, text, character)
    FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION omni333.record_evidence(uuid, text, text, character)
    TO authenticated, service_role;

ALTER FUNCTION omni333.rpc_insert_evidence(text, text, text, jsonb, text, text, text)
    SET search_path = 'omni333', 'extensions', 'pg_catalog';
REVOKE EXECUTE ON FUNCTION omni333.rpc_insert_evidence(text, text, text, jsonb, text, text, text)
    FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION omni333.rpc_insert_evidence(text, text, text, jsonb, text, text, text)
    TO authenticated, service_role;
=== END DDL: omni333_hardening.sql ===`;

export const SNOWY2_ALL_ARTIFACTS: Snowy2SourceArtifact[] = [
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
    notes: 'OpenSSL headers isolated inside THIRD_PARTY_INCLUDES_START/END; uses CRYPTO_memcmp for C++20-clean constant-time compare.',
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
    id: 'sov-types-h',
    fileName: 'Snowy2SovereignGovernanceTypes.h',
    path: 'Source/Snowy2Twin/Public/Snowy2SovereignGovernanceTypes.h',
    language: 'cpp',
    compileStatus: 'RECONCILED_UNCOMPILED',
    notes: 'Reconciled with None = 0 defaults, VisibleAnywhere/BlueprintReadOnly, Category="Snowy2|Governance", stripped HolderId projection, and ContradictionResolution checks.',
    content: `#pragma once

#include "CoreMinimal.h"
#include "Snowy2SovereignGovernanceTypes.generated.h"

UENUM(BlueprintType)
enum class EEvidenceCategory : uint8
{
\tNone = 0,
\tE01_CostScheduleCommissioning = 1,
\tE02_EngineeringGeotechnicalSafetyEnvironment = 2,
\tE03_ContractorPerformanceClaimsFinancing = 3,
\tE04_GovernanceRiskOwnershipDataIntegrity = 4,
\tE05_SystemsGovernanceAiCyberOtSafety = 5,
\tE06_InvestmentAppraisalLegalAuthorityApprovals = 6
};

UENUM(BlueprintType)
enum class EEvidenceResult : uint8
{
\tUnassessed = 0,
\tVerified = 1,
\tContradicted = 2,
\tQuarantined = 3
};

UENUM(BlueprintType)
enum class ESnowy2EvidenceEventKind : uint8
{
\tNone = 0,
\tReview = 1,
\tEvidenceSubmission = 2,
\tContradictionResolution = 3
};

UENUM(BlueprintType)
enum class EReleaseDecision : uint8
{
\tWithheld = 0,
\tApprovedWithQualifications = 1,
\tApproved = 2
};

UENUM(BlueprintType)
enum class EBoardDecision : uint8
{
\tWithheld = 0,
\tAdopted = 1,
\tRejected = 2,
\tDeferred = 3,
\tAmended = 4
};

UENUM(BlueprintType)
enum class EOperationalPlane : uint8
{
\tNone = 0,
\tRestrictedOperational = 1,
\tSovereignControl = 2,
\tPublicTransparency = 3
};

UENUM(BlueprintType)
enum class EWHSStatutoryStatus : uint8
{
\tNonCompliant = 0,
\tUnderReview = 1,
\tCompliant = 2
};

UENUM(BlueprintType)
enum class ESociCyberIncidentImpact : uint8
{
\tCritical = 0,
\tHigh = 1,
\tMedium = 2,
\tLow = 3,
\tNone = 4
};

UENUM(BlueprintType)
enum class EOTCyberSecurityZoneStatus : uint8
{
\tCompromised = 0,
\tQuarantined = 1,
\tDegraded = 2,
\tApproved = 3
};

UENUM(BlueprintType)
enum class EStatutoryDisposition : uint8
{
\tNotAssessed = 0,
\tBlocked = 1,
\tConditional = 2,
\tReleaseEligible = 3
};

UENUM(BlueprintType)
enum class ESnowy2GateReason : uint8
{
\tNone = 0,
\tPassed = 1,
\tPrerequisiteG13Failed = 2,
\tTimeUnanchored = 3,
\tDeploymentExpired = 4,
\tLedgerNotFresh = 5,
\tQuarantineActive = 6,
\tBoardPackNotAdopted = 7,
\tBoardPackMismatch = 8,
\tBoardAuthorityInvalid = 9,
\tWhsNonCompliant = 10,
\tEnvironmentalEscalationActive = 11,
\tCyberIncidentActive = 12,
\tOtZoneNotApproved = 13,
\tSignatoriesIncompleteOrStale = 14,
\tEvidenceDigestUnavailable = 15,
\tSodSignatoryConflict = 16,
\tSodEvidenceConflict = 17,
\tSodQuarantineController = 18,
\tSodBoardOfficerConflict = 19,
\tSignatoryVeto = 20,
\tRegistryDigestMismatch = 21,
\tDispositionNotEligible = 22
};

USTRUCT(BlueprintType)
struct SNOWY2TWIN_API FSnowy2EvidenceRecord
{
\tGENERATED_BODY()
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tEEvidenceCategory Category = EEvidenceCategory::None;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tEEvidenceResult Result = EEvidenceResult::Unassessed;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString TruncatedPublicHash;
};

USTRUCT(BlueprintType)
struct SNOWY2TWIN_API FSnowy2EvidenceEvent
{
\tGENERATED_BODY()
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tint64 Sequence = 0;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tESnowy2EvidenceEventKind EventKind = ESnowy2EvidenceEventKind::None;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tEEvidenceCategory Category = EEvidenceCategory::None;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tEEvidenceResult Result = EEvidenceResult::Unassessed;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> PreviousEventHash;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString EvidenceRecordId;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString ReviewerPseudonym; // Salted HMAC-SHA256 hex string
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString ReviewerRole;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFDateTime ApprovalDateUtc = FDateTime(0);
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString StatutoryComplianceReference;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString AuditNotes;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString KeyId;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> Signature;

\tbool HasRequiredFields() const
\t{
\t\treturn Sequence > 0
\t\t\t&& EventKind != ESnowy2EvidenceEventKind::None
\t\t\t&& Category != EEvidenceCategory::None
\t\t\t&& Result != EEvidenceResult::Unassessed
\t\t\t&& PreviousEventHash.Num() == 32
\t\t\t&& !EvidenceRecordId.IsEmpty()
\t\t\t&& !ReviewerPseudonym.IsEmpty()
\t\t\t&& !ReviewerRole.IsEmpty()
\t\t\t&& ApprovalDateUtc != FDateTime(0)
\t\t\t&& !KeyId.IsEmpty()
\t\t\t&& Signature.Num() == 64;
\t}
};

USTRUCT(BlueprintType)
struct SNOWY2TWIN_API FSnowy2ContradictionResolution
{
\tGENERATED_BODY()
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFSnowy2EvidenceEvent Event;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString PrimaryKeyId;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> PrimarySignature;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString SecondaryKeyId;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> SecondarySignature;

\tbool HasRequiredFields() const
\t{
\t\treturn Event.HasRequiredFields()
\t\t\t&& Event.EventKind == ESnowy2EvidenceEventKind::ContradictionResolution
\t\t\t&& Event.KeyId.Equals(PrimaryKeyId, ESearchCase::CaseSensitive)
\t\t\t&& !PrimaryKeyId.IsEmpty()
\t\t\t&& PrimarySignature.Num() == 64
\t\t\t&& !SecondaryKeyId.IsEmpty()
\t\t\t&& SecondarySignature.Num() == 64
\t\t\t&& !PrimaryKeyId.Equals(SecondaryKeyId, ESearchCase::CaseSensitive);
\t}
};

USTRUCT(BlueprintType)
struct SNOWY2TWIN_API FSnowy2LedgerCheckpoint
{
\tGENERATED_BODY()
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString KeyId;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tint64 LatestSequence = 0;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> ExpectedHeadHash;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> ExpectedRegistryDigest;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFDateTime IssuedAtUtc = FDateTime(0);
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> Signature;

\tbool HasRequiredFields() const
\t{
\t\treturn !KeyId.IsEmpty()
\t\t\t&& LatestSequence >= 0
\t\t\t&& ExpectedHeadHash.Num() == 32
\t\t\t&& ExpectedRegistryDigest.Num() == 32
\t\t\t&& IssuedAtUtc != FDateTime(0)
\t\t\t&& Signature.Num() == 64;
\t}
};

// Internal execution signatory tracking (C++ exclusive; HolderId excluded from Blueprint)
struct SNOWY2TWIN_API FSnowy2ReleaseSignatory
{
\tFString Role;
\tFString KeyId;
\tFString HolderId;
\tTArray<uint8> BoundEvidenceDigest;
\tEReleaseDecision SignedDecision = EReleaseDecision::Withheld;
\tFDateTime SignedDateUtc = FDateTime(0);
\tTArray<uint8> Signature;

\tbool HasRequiredFields() const
\t{
\t\treturn !Role.IsEmpty()
\t\t\t&& !KeyId.IsEmpty()
\t\t\t&& !HolderId.IsEmpty()
\t\t\t&& BoundEvidenceDigest.Num() == 32
\t\t\t&& Signature.Num() == 64
\t\t\t&& SignedDateUtc != FDateTime(0)
\t\t\t&& SignedDecision != EReleaseDecision::Withheld;
\t}
};

USTRUCT(BlueprintType)
struct SNOWY2TWIN_API FSnowy2SignatoryStatusView
{
\tGENERATED_BODY()
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString Role;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tEReleaseDecision SignedDecision = EReleaseDecision::Withheld;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFDateTime SignedDateUtc = FDateTime(0);
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tbool bSignatureValid = false;
};

USTRUCT(BlueprintType)
struct SNOWY2TWIN_API FSnowy2TimeAttestation
{
\tGENERATED_BODY()
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString SignerKeyId;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> ChallengeNonce;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFDateTime ServiceTimeUtc = FDateTime(0);
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> Signature;

\tbool HasRequiredFields() const
\t{
\t\treturn !SignerKeyId.IsEmpty()
\t\t\t&& ChallengeNonce.Num() == 32
\t\t\t&& ServiceTimeUtc != FDateTime(0)
\t\t\t&& Signature.Num() == 64;
\t}
};

namespace Snowy2Validate
{
\tFORCEINLINE bool IsValidReleaseDecision(EReleaseDecision D)
\t{
\t\treturn D == EReleaseDecision::Withheld
\t\t\t|| D == EReleaseDecision::ApprovedWithQualifications
\t\t\t|| D == EReleaseDecision::Approved;
\t}
\tFORCEINLINE bool IsValidOperationalPlane(EOperationalPlane P)
\t{
\t\treturn P == EOperationalPlane::RestrictedOperational
\t\t\t|| P == EOperationalPlane::SovereignControl;
\t}
}`,
  },
  {
    id: 'gov-structs-h',
    fileName: 'Snowy2GovernanceStructs.h',
    path: 'Source/Snowy2Twin/Public/Snowy2GovernanceStructs.h',
    language: 'cpp',
    compileStatus: 'RECONCILED_UNCOMPILED',
    notes: 'Read-only Blueprint metadata, explicit EOperationalPlane::None default, interval ordering checks, and Chair/Secretary key distinctness.',
    content: `#pragma once

#include "CoreMinimal.h"
#include "Snowy2SovereignGovernanceTypes.h"
#include "Snowy2GovernanceStructs.generated.h"

USTRUCT(BlueprintType)
struct SNOWY2TWIN_API FSnowy2BoardResolution
{
\tGENERATED_BODY()
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tint64 ResolutionSequence = 0;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> BoardPackDigest;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tEBoardDecision BoardDecision = EBoardDecision::Withheld;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFDateTime ResolutionDateUtc = FDateTime(0);
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFDateTime NextReviewDateUtc = FDateTime(0);
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString ResolutionReference;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString ChairKeyId;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> ChairSignature;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString SecretaryKeyId;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> SecretarySignature;

\tbool HasRequiredFields() const
\t{
\t\treturn ResolutionSequence > 0
\t\t\t&& BoardPackDigest.Num() == 32
\t\t\t&& BoardDecision != EBoardDecision::Withheld
\t\t\t&& ResolutionDateUtc != FDateTime(0)
\t\t\t&& NextReviewDateUtc != FDateTime(0)
\t\t\t&& NextReviewDateUtc > ResolutionDateUtc
\t\t\t&& !ResolutionReference.IsEmpty()
\t\t\t&& !ChairKeyId.IsEmpty()
\t\t\t&& ChairSignature.Num() == 64
\t\t\t&& !SecretaryKeyId.IsEmpty()
\t\t\t&& SecretarySignature.Num() == 64
\t\t\t&& !ChairKeyId.Equals(SecretaryKeyId, ESearchCase::CaseSensitive);
\t}
};

USTRUCT(BlueprintType)
struct SNOWY2TWIN_API FSnowy2ClearanceGrant
{
\tGENERATED_BODY()
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tint64 GrantSequence = 0;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tint64 BoundResolutionSequence = 0;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> BoundBoardPackDigest;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tEOperationalPlane TargetPlane = EOperationalPlane::None;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFDateTime GrantTimestampUtc = FDateTime(0);
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFDateTime ExpiryTimestampUtc = FDateTime(0);
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString GrantorKeyId;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tTArray<uint8> GrantorSignature;
\tUPROPERTY(VisibleAnywhere, BlueprintReadOnly, Category = "Snowy2|Governance")
\tFString PermittedOperationalEnvelope;

\tbool HasRequiredFields() const
\t{
\t\treturn GrantSequence > 0
\t\t\t&& BoundResolutionSequence > 0
\t\t\t&& BoundBoardPackDigest.Num() == 32
\t\t\t&& TargetPlane != EOperationalPlane::None
\t\t\t&& TargetPlane != EOperationalPlane::PublicTransparency
\t\t\t&& GrantTimestampUtc != FDateTime(0)
\t\t\t&& ExpiryTimestampUtc != FDateTime(0)
\t\t\t&& ExpiryTimestampUtc > GrantTimestampUtc
\t\t\t&& !GrantorKeyId.IsEmpty()
\t\t\t&& GrantorSignature.Num() == 64
\t\t\t&& !PermittedOperationalEnvelope.IsEmpty();
\t}
};`,
  },
  {
    id: 'canonical-h',
    fileName: 'Snowy2Canonical.h',
    path: 'Source/Snowy2Twin/Public/Snowy2Canonical.h',
    language: 'cpp',
    compileStatus: 'RECONCILED_UNCOMPILED',
    notes: 'Domain tags migrated to inline constexpr ANSICHAR[] UTF-8 literals passed via FAnsiStringView.',
    content: `#pragma once

#include "CoreMinimal.h"
#include "Containers/StringView.h"
#include "Snowy2Crypto.h"
#include "Snowy2SovereignGovernanceTypes.h"
#include "Snowy2GovernanceStructs.h"

namespace Snowy2Internal
{
\tinline constexpr ANSICHAR TagDeployment[] = "SNOWY2/DEPLOYMENT/v1";
\tinline constexpr ANSICHAR TagKeyRegistry[] = "SNOWY2/KEY_REGISTRY/v1";
\tinline constexpr ANSICHAR TagGenesis[] = "SNOWY2/GENESIS/v1";
\tinline constexpr ANSICHAR TagEvent[] = "SNOWY2/EVENT/v1";
\tinline constexpr ANSICHAR TagContradictionRes[] = "SNOWY2/CONTRADICTION_RES/v1";
\tinline constexpr ANSICHAR TagCheckpoint[] = "SNOWY2/CHECKPOINT/v1";
\tinline constexpr ANSICHAR TagBoardPack[] = "SNOWY2/BOARD_PACK/v1";
\tinline constexpr ANSICHAR TagBoardResolution[] = "SNOWY2/BOARD_RES/v1";
\tinline constexpr ANSICHAR TagClearanceGrant[] = "SNOWY2/CLEARANCE/v1";
\tinline constexpr ANSICHAR TagTimeAttestation[] = "SNOWY2/TIME_ATTESTATION/v1";

\tSNOWY2TWIN_API bool ValidateCanonicalUtf8(TArrayView<const uint8> Bytes);

\tclass SNOWY2TWIN_API FCanonicalWriter
\t{
\tpublic:
\t\tFCanonicalWriter(FAnsiStringView InTag, TArrayView<const uint8> InLedgerId);
\t\tFCanonicalWriter& U8(uint8 V);
\t\tFCanonicalWriter& U16(uint16 V);
\t\tFCanonicalWriter& U32(uint32 V);
\t\tFCanonicalWriter& I64(int64 V);
\t\tFCanonicalWriter& Date(const FDateTime& D);
\t\tFCanonicalWriter& Raw(TArrayView<const uint8> Bytes);
\t\tFCanonicalWriter& Blob(TArrayView<const uint8> Bytes);
\t\tFCanonicalWriter& String(const FString& S);
\t\tbool Finish(TArray<uint8>& OutBytes);
\tprivate:
\t\tTArray<uint8> Buffer;
\t\tbool bHasError = false;
\t\tbool bFinished = false;
\t};

\tclass SNOWY2TWIN_API FCanonicalReader
\t{
\tpublic:
\t\tFCanonicalReader(TArrayView<const uint8> InBytes);
\t\tbool U8(uint8& Out);
\t\tbool U16(uint16& Out);
\t\tbool U32(uint32& Out);
\t\tbool I64(int64& Out);
\t\tbool Date(FDateTime& Out);
\t\tbool Fixed(uint8* OutDest, int32 Len);
\t\tbool Blob(TArray<uint8>& OutBytes, int32 MaxLength = 1024 * 1024);
\t\tbool String(FString& OutString, int32 MaxLength = 64 * 1024);
\t\tint32 Remaining() const { return Data.Num() - Offset; }
\tprivate:
\t\tTArrayView<const uint8> Data;
\t\tint32 Offset = 0;
\t};

\tSNOWY2TWIN_API bool BuildBoardPackBytes(
\t\tTArrayView<const uint8> LedgerId,
\t\tTArrayView<const uint8> EvidenceDigest,
\t\tEReleaseDecision ProposedDecision,
\t\tTArrayView<const uint8> SignatorySetDigest,
\t\tTArray<uint8>& OutBytes);

\tSNOWY2TWIN_API bool BuildCanonicalBoardResolutionBytes(
\t\tTArrayView<const uint8> LedgerId,
\t\tconst FSnowy2BoardResolution& InRes,
\t\tTArray<uint8>& OutBytes);

\tSNOWY2TWIN_API bool BuildCanonicalClearanceGrantBytes(
\t\tTArrayView<const uint8> LedgerId,
\t\tconst FSnowy2ClearanceGrant& InGrant,
\t\tTArray<uint8>& OutBytes);

\tSNOWY2TWIN_API bool BuildCanonicalEventBytes(
\t\tTArrayView<const uint8> LedgerId,
\t\tconst FSnowy2EvidenceEvent& InEvent,
\t\tTArray<uint8>& OutBytes);

\tSNOWY2TWIN_API bool BuildCanonicalContradictionResolutionBytes(
\t\tTArrayView<const uint8> LedgerId,
\t\tconst FSnowy2ContradictionResolution& InRes,
\t\tTArray<uint8>& OutBytes);

\tSNOWY2TWIN_API bool BuildCanonicalCheckpointBytes(
\t\tTArrayView<const uint8> LedgerId,
\t\tconst FSnowy2LedgerCheckpoint& InCheckpoint,
\t\tTArray<uint8>& OutBytes);

\tSNOWY2TWIN_API bool BuildCanonicalTimeAttestationBytes(
\t\tTArrayView<const uint8> LedgerId,
\t\tconst FSnowy2TimeAttestation& InAttestation,
\t\tTArray<uint8>& OutBytes);
}`,
  },
  {
    id: 'canonical-cpp',
    fileName: 'Snowy2Canonical.cpp (TRUNCATION FLAGGED)',
    path: 'Source/Snowy2Twin/Private/Snowy2Canonical.cpp',
    language: 'cpp',
    compileStatus: 'RECONCILED_UNCOMPILED',
    notes: 'Reconciled verbatim through BuildCanonicalClearanceGrantBytes. Submitted paste truncated inside BuildCanonicalEventBytes at Writer.U8(static_cast<uint8>(In — NOT fabricated beyond paste.',
    content: `#include "Snowy2Canonical.h"

namespace Snowy2Internal
{
\tbool ValidateCanonicalUtf8(TArrayView<const uint8> Bytes)
\t{
\t\tconst uint8* Ptr = Bytes.GetData();
\t\tconst int32 Len = Bytes.Num();
\t\t// Leading UTF-8 BOM (0xEF, 0xBB, 0xBF) rejected at index 0.
\t\tif (Len >= 3 && Ptr[0] == 0xEF && Ptr[1] == 0xBB && Ptr[2] == 0xBF) return false;
\t\tint32 Index = 0;
\t\twhile (Index < Len)
\t\t{
\t\t\tconst uint8 B1 = Ptr[Index++];
\t\t\tif (B1 == 0x00 || B1 == '\\r') return false;
\t\t\tif (B1 <= 0x7F) continue;
\t\t\tif ((B1 & 0xE0) == 0xC0)
\t\t\t{
\t\t\t\tif (Index >= Len) return false;
\t\t\t\tconst uint8 B2 = Ptr[Index++];
\t\t\t\tif ((B2 & 0xC0) != 0x80) return false;
\t\t\t\tif ((((B1 & 0x1F) << 6) | (B2 & 0x3F)) < 0x80) return false;
\t\t\t}
\t\t\telse if ((B1 & 0xF0) == 0xE0)
\t\t\t{
\t\t\t\tif (Index + 1 >= Len) return false;
\t\t\t\tconst uint8 B2 = Ptr[Index++];
\t\t\t\tconst uint8 B3 = Ptr[Index++];
\t\t\t\tif ((B2 & 0xC0) != 0x80 || (B3 & 0xC0) != 0x80) return false;
\t\t\t\tconst uint32 CP = ((B1 & 0x0F) << 12) | ((B2 & 0x3F) << 6) | (B3 & 0x3F);
\t\t\t\tif (CP < 0x800 || (CP >= 0xD800 && CP <= 0xDFFF)) return false;
\t\t\t}
\t\t\telse if ((B1 & 0xF8) == 0xF0)
\t\t\t{
\t\t\t\tif (Index + 2 >= Len) return false;
\t\t\t\tconst uint8 B2 = Ptr[Index++];
\t\t\t\tconst uint8 B3 = Ptr[Index++];
\t\t\t\tconst uint8 B4 = Ptr[Index++];
\t\t\t\tif ((B2 & 0xC0) != 0x80 || (B3 & 0xC0) != 0x80 || (B4 & 0xC0) != 0x80) return false;
\t\t\t\tconst uint32 CP = ((B1 & 0x07) << 18) | ((B2 & 0x3F) << 12) | ((B3 & 0x3F) << 6) | (B4 & 0x3F);
\t\t\t\tif (CP < 0x10000 || CP > 0x10FFFF) return false;
\t\t\t}
\t\t\telse return false;
\t\t}
\t\treturn true;
\t}

\tFCanonicalWriter::FCanonicalWriter(FAnsiStringView InTag, TArrayView<const uint8> InLedgerId)
\t{
\t\tif (InLedgerId.Num() != 32 || InTag.IsEmpty()) { bHasError = true; return; }
\t\tBlob(TArrayView<const uint8>(reinterpret_cast<const uint8*>(InTag.GetData()), InTag.Len()));
\t\tBlob(InLedgerId);
\t}

\tFCanonicalWriter& FCanonicalWriter::U8(uint8 V) { if (bFinished) { bHasError = true; return *this; } Buffer.Add(V); return *this; }
\tFCanonicalWriter& FCanonicalWriter::U16(uint16 V) { if (bFinished) { bHasError = true; return *this; } Buffer.Add((V >> 8) & 0xFF); Buffer.Add(V & 0xFF); return *this; }
\tFCanonicalWriter& FCanonicalWriter::U32(uint32 V) { if (bFinished) { bHasError = true; return *this; } for (int32 S = 24; S >= 0; S -= 8) Buffer.Add((V >> S) & 0xFF); return *this; }
\tFCanonicalWriter& FCanonicalWriter::I64(int64 V) { if (bFinished) { bHasError = true; return *this; } const uint64 UV = static_cast<uint64>(V); for (int32 S = 56; S >= 0; S -= 8) Buffer.Add((UV >> S) & 0xFF); return *this; }
\tFCanonicalWriter& FCanonicalWriter::Date(const FDateTime& D) { return I64(D.GetTicks()); }
\tFCanonicalWriter& FCanonicalWriter::Raw(TArrayView<const uint8> Bytes) { if (bFinished) { bHasError = true; return *this; } Buffer.Append(Bytes.GetData(), Bytes.Num()); return *this; }
\tFCanonicalWriter& FCanonicalWriter::Blob(TArrayView<const uint8> Bytes) { if (bFinished || Bytes.Num() > 1024 * 1024) { bHasError = true; return *this; } U32(static_cast<uint32>(Bytes.Num())); return Raw(Bytes); }

\tFCanonicalWriter& FCanonicalWriter::String(const FString& S)
\t{
\t\tif (bFinished) { bHasError = true; return *this; }
\t\tconst TCHAR* Chars = *S;
\t\tfor (int32 i = 0; i < S.Len(); ++i)
\t\t{
\t\t\tconst uint16 Val = static_cast<uint16>(Chars[i]);
\t\t\tif (Val == 0x0000 || (Val >= 0xD800 && Val <= 0xDFFF)) { bHasError = true; return *this; }
\t\t}
\t\tFTCHARToUTF8 Utf8(*S, S.Len());
\t\tTArrayView<const uint8> View(reinterpret_cast<const uint8*>(Utf8.Get()), Utf8.Length());
\t\tif (View.Num() > 64 * 1024 || !ValidateCanonicalUtf8(View)) { bHasError = true; return *this; }
\t\treturn Blob(View);
\t}

\tbool FCanonicalWriter::Finish(TArray<uint8>& OutBytes)
\t{
\t\tif (bHasError || bFinished) { OutBytes.Reset(); return false; }
\t\tbFinished = true;
\t\tOutBytes = MoveTemp(Buffer);
\t\treturn true;
\t}

\tbool BuildBoardPackBytes(
\t\tTArrayView<const uint8> LedgerId,
\t\tTArrayView<const uint8> EvidenceDigest,
\t\tEReleaseDecision ProposedDecision,
\t\tTArrayView<const uint8> SignatorySetDigest,
\t\tTArray<uint8>& OutBytes)
\t{
\t\tOutBytes.Reset();
\t\tif (LedgerId.Num() != 32 || EvidenceDigest.Num() != 32 || !Snowy2Validate::IsValidReleaseDecision(ProposedDecision))
\t\t\treturn false;
\t\tif (ProposedDecision == EReleaseDecision::Withheld)
\t\t{
\t\t\tif (SignatorySetDigest.Num() != 0) return false;
\t\t}
\t\telse
\t\t{
\t\t\tif (SignatorySetDigest.Num() != 32) return false;
\t\t}
\t\tFCanonicalWriter Writer(TagBoardPack, LedgerId);
\t\tWriter.Blob(EvidenceDigest);
\t\tWriter.U8(static_cast<uint8>(ProposedDecision));
\t\tWriter.Blob(SignatorySetDigest);
\t\treturn Writer.Finish(OutBytes);
\t}

\tbool BuildCanonicalBoardResolutionBytes(TArrayView<const uint8> LedgerId, const FSnowy2BoardResolution& InRes, TArray<uint8>& OutBytes)
\t{
\t\tOutBytes.Reset();
\t\tif (LedgerId.Num() != 32 || InRes.BoardPackDigest.Num() != 32) return false;
\t\tFCanonicalWriter Writer(TagBoardResolution, LedgerId);
\t\tWriter.I64(InRes.ResolutionSequence).Blob(InRes.BoardPackDigest).U8(static_cast<uint8>(InRes.BoardDecision))
\t\t\t.Date(InRes.ResolutionDateUtc).Date(InRes.NextReviewDateUtc).String(InRes.ResolutionReference)
\t\t\t.String(InRes.ChairKeyId).String(InRes.SecretaryKeyId);
\t\treturn Writer.Finish(OutBytes);
\t}

\tbool BuildCanonicalClearanceGrantBytes(TArrayView<const uint8> LedgerId, const FSnowy2ClearanceGrant& InGrant, TArray<uint8>& OutBytes)
\t{
\t\tOutBytes.Reset();
\t\tif (LedgerId.Num() != 32 || InGrant.BoundBoardPackDigest.Num() != 32) return false;
\t\tFCanonicalWriter Writer(TagClearanceGrant, LedgerId);
\t\tWriter.I64(InGrant.GrantSequence).I64(InGrant.BoundResolutionSequence).Blob(InGrant.BoundBoardPackDigest)
\t\t\t.U8(static_cast<uint8>(InGrant.TargetPlane)).Date(InGrant.GrantTimestampUtc).Date(InGrant.ExpiryTimestampUtc)
\t\t\t.String(InGrant.GrantorKeyId).String(InGrant.PermittedOperationalEnvelope);
\t\treturn Writer.Finish(OutBytes);
\t}

\t// [SOURCE PASTE TRUNCATED HERE inside BuildCanonicalEventBytes]
\t// Supply remaining bodies for BuildCanonicalEventBytes, ContradictionResolution,
\t// Checkpoint, TimeAttestation, FSnowy2LedgerCore, USnowy2DigitalTwinSubsystem,
\t// and test .Target.cs before attempting UBT / Catch2 compilation.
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
\t\tPublicDependencyModuleNames.AddRange(new string[] { "Core", "CoreUObject", "Engine" });
\t\t// OpenSSL is intentionally private: Snowy2Crypto.h exposes zero OpenSSL types.
\t\tPrivateDependencyModuleNames.AddRange(new string[] { "OpenSSL" });
\t}
}`,
  },
  {
    id: 'canonical-rules',
    fileName: 'Section2_7_LedgerCore_Invariants.md',
    path: 'Docs/Snowy2Twin/Section2_7_LedgerCore_Invariants.md',
    language: 'markdown',
    compileStatus: 'RECONCILED_UNCOMPILED',
    notes: 'Required invariants inside FSnowy2LedgerCore & USnowy2DigitalTwinSubsystem before UBT/Catch2 sign-off.',
    content: `# Snowy 2.0 Section 2.7 — Required Ledger Core & Subsystem Invariants

Status: RECONCILED_UNCOMPILED | Approval: HUMAN_CAB_ONLY | Release: NO_GO_FOR_PRODUCTION

1. Key-to-Holder Separation of Duties (CAB-SOD-*) — compare resolved physical HolderId, never only KeyId.
2. Contradiction Resolution Event Isolation — enforce EventKind == ContradictionResolution & Event.KeyId == PrimaryKeyId; reject plain EvidenceEvent entries with EventKind == ContradictionResolution.
3. Strict Canonical Decoding — enforce Reader.Remaining() == 0 after final field.
4. Canonical Holder Set Ordering — ordinal UTF-8 byte sort before serializing FSnowy2HolderSet.
5. Constant-Time Pack Digest Check — route M1 BoardPackDigest checks through Snowy2Crypto::ConstantTimeEquals.
6. Reviewer Pseudonym Protection — externally keyed HMAC-SHA-256 over UTF-8 reviewer name.
7. Time Encoding Parity — FDateTime::GetTicks() (100 ns ticks since 0001-01-01 UTC).
8. Open Files Required Before Compilation: remainder of Snowy2Canonical.cpp, IsAcceptableEd25519PublicKey body, FSnowy2LedgerCore.cpp, USnowy2DigitalTwinSubsystem, and test .Target.cs.`,
  },
];

export const SNOWY2_PLANE_C_ENV_28: Snowy2EnvVarSpec[] = [
  { name: 'SUPABASE_URL', group: 'TRANSPORT', type: 'default', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: 'https://a116048c-e2e1-4d0c-8ec4-ab9cf3ad6cb5.supabase.co', note: 'Placeholder project ref from spec; human must confirm real Supabase project URL.' },
  { name: 'SUPABASE_ANON_KEY', group: 'AUTH_SECRET', type: 'secret', status: 'EMPTY_HUMAN_REQUIRED', valueDisplay: '(empty — not fabricated)', note: 'Supply real anon JWT in Postman environment.' },
  { name: 'SUPABASE_SERVICE_ROLE_KEY', group: 'AUTH_SECRET', type: 'secret', status: 'EMPTY_HUMAN_REQUIRED', valueDisplay: '(empty — not fabricated)', note: 'Supply restricted service-role JWT in Postman environment.' },
  { name: 'AUTH_BEARER_TOKEN', group: 'AUTH_SECRET', type: 'secret', status: 'EMPTY_HUMAN_REQUIRED', valueDisplay: '(empty — not fabricated)', note: 'Supply valid CAB Auditor JWT in Postman environment.' },
  { name: 'ACTIVE_LEDGER_ID', group: 'LEDGER_STATE', type: 'default', status: 'CONFIGURED_TEST_VECTOR', valueDisplay: 'a0a1a2a3...b8b9babbbcbdbebf (32 bytes)', note: '32-byte test ledger ID used for domain separation.' },
  { name: 'CURRENT_SEQUENCE', group: 'LEDGER_STATE', type: 'default', status: 'CONFIGURED_TEST_VECTOR', valueDisplay: '1', note: 'Monotonic event sequence start pointer.' },
  { name: 'PREVIOUS_HASH', group: 'LEDGER_STATE', type: 'default', status: 'SPEC_HASH_VECTOR', valueDisplay: 'e3b0c442...b855 (SHA-256(""))', note: 'Empty-string SHA-256 initial genesis vector.' },
  { name: 'CURRENT_EVIDENCE_DIGEST', group: 'LEDGER_STATE', type: 'default', status: 'SPEC_HASH_VECTOR', valueDisplay: 'd4735e3a...ab35 (SHA-256("2"))', note: 'Placeholder deterministic SHA-256 test vector ("2").' },
  { name: 'SIGNATORY_SET_DIGEST', group: 'LEDGER_STATE', type: 'default', status: 'SPEC_HASH_VECTOR', valueDisplay: '9f86d081...0a08 (SHA-256("test"))', note: 'Placeholder deterministic SHA-256 test vector ("test").' },
  { name: 'ACTIVE_BOARD_PACK_DIGEST', group: 'LEDGER_STATE', type: 'default', status: 'EMPTY_HUMAN_REQUIRED', valueDisplay: '(computed on demand via RG-043)', note: 'Use Plane D live golden-vector verifier to compute canonical SHA-256.' },
  { name: 'REQ_EVENT_ID', group: 'LEDGER_STATE', type: 'default', status: 'CONFIGURED_TEST_VECTOR', valueDisplay: '(runtime: EV-000001)', note: 'Populated by external TS/Python runner (Zero-JS Postman policy).' },
  { name: 'REQ_PREV_HASH', group: 'LEDGER_STATE', type: 'default', status: 'CONFIGURED_TEST_VECTOR', valueDisplay: '(runtime chain pointer)', note: 'Propagated only after HTTP 200 verification.' },
  { name: 'ROOT_KEY_01_PUB', group: 'RFC8032_PUBKEY', type: 'default', status: 'CONFIGURED_TEST_VECTOR', valueDisplay: 'd75a9801...511a', note: 'Seed MATCHES pubkey (RFC 8032 TV1).' },
  { name: 'KEY_AUDITOR_01_PUB', group: 'RFC8032_PUBKEY', type: 'default', status: 'CONFIGURED_TEST_VECTOR', valueDisplay: '3d4017c3...660c', note: 'Seed MATCHES pubkey (RFC 8032 TV2).' },
  { name: 'KEY_E02_GEOTECH_PUB', group: 'RFC8032_PUBKEY', type: 'default', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: 'fc51cd8e...8025', note: 'SEED MISMATCH — run Plane D verifier for details.' },
  { name: 'KEY_CAE_RESOLVER_PUB', group: 'RFC8032_PUBKEY', type: 'default', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '24c25f41...096e', note: 'SEED MISMATCH — run Plane D verifier for details.' },
  { name: 'KEY_GC_RESOLVER_PUB', group: 'RFC8032_PUBKEY', type: 'default', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '8e1b12b5...c38e', note: 'SEED MISMATCH — run Plane D verifier for details.' },
  { name: 'KEY_BOARD_CHAIR_PUB', group: 'RFC8032_PUBKEY', type: 'default', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '19bf2e3f...157a', note: 'SEED MISMATCH — run Plane D verifier for details.' },
  { name: 'KEY_COMPANY_SEC_PUB', group: 'RFC8032_PUBKEY', type: 'default', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: 'b56832fb...c439', note: 'SEED MISMATCH — run Plane D verifier for details.' },
  { name: 'KEY_SEC_OFFICER_PUB', group: 'RFC8032_PUBKEY', type: 'default', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '6a4f210e...921', note: 'SEED MISMATCH — run Plane D verifier for details.' },
  { name: 'ROOT_KEY_01_SEED', group: 'RFC8032_SEED', type: 'secret', status: 'CONFIGURED_TEST_VECTOR', valueDisplay: '(kept server-side for dry-run check)', note: 'Public RFC 8032 TV1 test seed — never production.' },
  { name: 'KEY_AUDITOR_01_SEED', group: 'RFC8032_SEED', type: 'secret', status: 'CONFIGURED_TEST_VECTOR', valueDisplay: '(kept server-side for dry-run check)', note: 'Public RFC 8032 TV2 test seed — never production.' },
  { name: 'KEY_E02_GEOTECH_SEED', group: 'RFC8032_SEED', type: 'secret', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '(kept server-side for dry-run check)', note: 'Does NOT derive fc51cd8e... — see Plane D audit.' },
  { name: 'KEY_CAE_RESOLVER_SEED', group: 'RFC8032_SEED', type: 'secret', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '(kept server-side for dry-run check)', note: 'Does NOT derive 24c25f41... — see Plane D audit.' },
  { name: 'KEY_GC_RESOLVER_SEED', group: 'RFC8032_SEED', type: 'secret', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '(kept server-side for dry-run check)', note: 'Does NOT derive 8e1b12b5... — see Plane D audit.' },
  { name: 'KEY_BOARD_CHAIR_SEED', group: 'RFC8032_SEED', type: 'secret', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '(kept server-side for dry-run check)', note: 'Does NOT derive 19bf2e3f... — see Plane D audit.' },
  { name: 'KEY_COMPANY_SEC_SEED', group: 'RFC8032_SEED', type: 'secret', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '(kept server-side for dry-run check)', note: 'Does NOT derive b56832fb... — see Plane D audit.' },
  { name: 'KEY_SEC_OFFICER_SEED', group: 'RFC8032_SEED', type: 'secret', status: 'PLACEHOLDER_UNVERIFIED', valueDisplay: '(kept server-side for dry-run check)', note: 'Does NOT derive 6a4f210e... — see Plane D audit.' },
];

export const SNOWY2_PLANE_C_REQUESTS_6: Snowy2PlaneCRequest[] = [
  {
    id: '01',
    name: '01_Ingest_Evidence_Event_Positive',
    method: 'POST',
    path: '/rest/v1/rpc/rpc_insert_evidence',
    authMode: 'SERVICE_ROLE',
    expectedStatus: '200 OK',
    category: 'POSITIVE',
    summary: 'Ingests EV-000001 (E02 geotechnical reading 142.85 kPa) and advances PREVIOUS_HASH / CURRENT_SEQUENCE on hash_self return.',
    scriptPolicyNote: 'CONFLICT FLAGGED: Spec signature e5564300... is RFC 8032 TV1 over empty bytes (""), not EV-000001. Run signing & assertions in external TS/Python runner.',
  },
  {
    id: '02',
    name: '02_Verify_Qubit_Signature_Authenticated',
    method: 'POST',
    path: '/rest/v1/rpc/verify_qubit_signature',
    authMode: 'ANON_PLUS_CAB_BEARER',
    expectedStatus: '200 OK (boolean)',
    category: 'POSITIVE',
    summary: 'Verifies Sanctuary RPC qubit signature using anon key + CAB auditor bearer token.',
    scriptPolicyNote: 'Zero-JS contract — validate boolean response externally over HTTPS TLS 1.3.',
  },
  {
    id: '03',
    name: '03_Submit_CAB_Vote_Positive',
    method: 'POST',
    path: '/rest/v1/rpc/omni333_submit_cab_vote',
    authMode: 'ANON_PLUS_CAB_BEARER',
    expectedStatus: '200 OK (vote_status=RECORDED)',
    category: 'POSITIVE',
    summary: 'Submits human CAB vote payload (p_vote=APPROVE, rationale referencing 0.05 mm design tolerance).',
    scriptPolicyNote: 'HUMAN_CAB_ONLY — never executed autonomously.',
  },
  {
    id: '04',
    name: '04_Ingest_Evidence_Tampered_Signature',
    method: 'POST',
    path: '/rest/v1/rpc/rpc_insert_evidence',
    authMode: 'SERVICE_ROLE',
    expectedStatus: '400 / 403',
    expectedErrorCode: 'SIGNATURE_INVALID',
    category: 'NEGATIVE_AT',
    summary: 'AT-01 negative test: flips first nibble of p_pqc_signature (e556... -> f556...) and asserts rejection.',
    scriptPolicyNote: 'Assert externally that DB sequence does not advance.',
  },
  {
    id: '05',
    name: '05_Ingest_Evidence_Stale_Sequence',
    method: 'POST',
    path: '/rest/v1/rpc/rpc_insert_evidence',
    authMode: 'SERVICE_ROLE',
    expectedStatus: '400 / 409',
    expectedErrorCode: 'SEQUENCE_OR_CHAIN_VIOLATION',
    category: 'NEGATIVE_AT',
    summary: 'AT-06 negative test: replays stale EV-000001 with zeroed hash_prev and asserts monotonic rejection.',
    scriptPolicyNote: 'Assert externally that chain pointer remains unchanged.',
  },
  {
    id: '06',
    name: '06_Ingest_Evidence_Sequence_Gap',
    method: 'POST',
    path: '/rest/v1/rpc/rpc_insert_evidence',
    authMode: 'SERVICE_ROLE',
    expectedStatus: '400',
    expectedErrorCode: 'SEQUENCE_GAP_REJECTED',
    category: 'NEGATIVE_AT',
    summary: 'AT-07 negative test: submits sequence N+2 with valid signature/hash_prev so the gap is the sole fault; asserts unchanged pointer.',
    scriptPolicyNote: 'Replace Postman pre-request script with external TS/Python runner.',
  },
];

export const SNOWY2_REGRESSION_MATRIX_63: Snowy2RegressionRow[] = [
  { id: 'RG-001', category: 'Board Adoption', condition: 'Active board resolution has decision Withheld', expectedAssertion: 'PreviewReleaseGate returns BoardPackNotAdopted (HTTP 200 with gate reason)' },
  { id: 'RG-002', category: 'Board Adoption', condition: 'TrustedTime >= BoardNextReviewUtc (> 90 days)', expectedAssertion: 'Gate evaluation returns BoardPackNotAdopted / Lapsed' },
  { id: 'RG-003', category: 'Board Adoption', condition: 'BoardPackDigest does not match live calculation', expectedAssertion: 'Gate evaluation returns BoardPackMismatch' },
  { id: 'RG-004', category: 'Board Authority', condition: 'Board Chair key revoked in registry (bRevoked=1)', expectedAssertion: 'Gate returns BoardAuthorityInvalid' },
  { id: 'RG-005', category: 'Board Authority', condition: 'Company Secretary key revoked in registry', expectedAssertion: 'Gate returns BoardAuthorityInvalid' },
  { id: 'RG-006', category: 'Board Authority', condition: 'Chair KeyId reassigned to different HolderId', expectedAssertion: 'Gate returns BoardAuthorityInvalid' },
  { id: 'RG-007', category: 'Board Authority', condition: 'Secretary KeyId reassigned to different HolderId', expectedAssertion: 'Gate returns BoardAuthorityInvalid' },
  { id: 'RG-008', category: 'Board Adoption', condition: 'Resolution decision is Rejected', expectedAssertion: 'Pack digest calculated using Withheld + empty blob' },
  { id: 'RG-009', category: 'Board Adoption', condition: 'Resolution decision is Deferred', expectedAssertion: 'Pack digest calculated using Withheld + empty blob' },
  { id: 'RG-010', category: 'Board Adoption', condition: 'Resolution decision is Amended', expectedAssertion: 'Rejected fail-closed (HTTP 400 / Gate Blocked)' },
  { id: 'RG-011', category: 'Live Ops Ceiling', condition: 'TrustedNowUtc() returns FDateTime(0)', expectedAssertion: 'Gate returns TimeUnanchored' },
  { id: 'RG-012', category: 'Live Ops Ceiling', condition: 'Checkpoint timestamp > 15 minutes stale', expectedAssertion: 'Gate returns LedgerNotFresh' },
  { id: 'RG-013', category: 'Live Ops Ceiling', condition: 'Sovereign quarantine flag set for ActiveEpoch', expectedAssertion: 'Gate returns QuarantineActive' },
  { id: 'RG-014', category: 'Live Ops Ceiling', condition: 'WHSStatus != Compliant', expectedAssertion: 'Gate returns WhsNonCompliant' },
  { id: 'RG-015', category: 'Live Ops Ceiling', condition: 'ActiveEnvironmentalBreachMask != 0', expectedAssertion: 'Gate returns EnvironmentalEscalationActive' },
  { id: 'RG-016', category: 'Live Ops Ceiling', condition: 'CyberSeverity != None', expectedAssertion: 'Gate returns CyberIncidentActive' },
  { id: 'RG-017', category: 'Live Ops Ceiling', condition: 'OTZoneState != Approved', expectedAssertion: 'Gate returns OtZoneNotApproved' },
  { id: 'RG-018', category: 'Signatory Gating', condition: 'ReleaseSignatories slot SignedDecision == Withheld', expectedAssertion: 'Gate returns SignatoryVeto' },
  { id: 'RG-019', category: 'Signatory Gating', condition: 'Proposed ceiling higher than signatory minimum', expectedAssertion: 'Ceiling clamped to signatory minimum' },
  { id: 'RG-020', category: 'Signatory Gating', condition: 'Registry rotated between composition and gate', expectedAssertion: 'Gate returns RegistryDigestMismatch' },
  { id: 'RG-021', category: 'Signatory Gating', condition: 'BoundEvidenceDigest != CurrentEvidenceDigest', expectedAssertion: 'Gate returns SignatoriesIncompleteOrStale' },
  { id: 'RG-022', category: 'Signatory Gating', condition: 'G13 statutory prerequisite flag false', expectedAssertion: 'Gate returns PrerequisiteG13Failed' },
  { id: 'RG-023', category: 'Signatory Gating', condition: 'CalculatedDisposition != ReleaseEligible', expectedAssertion: 'Gate returns DispositionNotEligible' },
  { id: 'RG-024', category: 'Signatory Gating', condition: 'Exactly 3 of 4 signatories signed', expectedAssertion: 'Gate returns SignatoriesIncompleteOrStale' },
  { id: 'RG-025', category: 'Signatory Gating', condition: 'Duplicate slot role across signatories', expectedAssertion: 'Ingestion rejected (HTTP 400)' },
  { id: 'RG-026', category: 'Signatory Gating', condition: 'Duplicate physical keyholder across slots (R8)', expectedAssertion: 'Gate returns SodSignatoryConflict' },
  { id: 'RG-027', category: 'Signatory Gating', condition: 'Signatory Ed25519 signature fails verification', expectedAssertion: 'Ingestion rejected (HTTP 400)' },
  { id: 'RG-028', category: 'Signatory Gating', condition: 'Signatory NotAfterUtc < TrustedTime', expectedAssertion: 'Gate returns SignatoriesIncompleteOrStale' },
  { id: 'RG-029', category: 'Separation of Duty', condition: 'Signatory holder in Core.GetHolderIds()', expectedAssertion: 'Gate returns SodEvidenceConflict (CAB-SOD-01)' },
  { id: 'RG-030', category: 'Separation of Duty', condition: 'Signatory holder in QuarantineControllerHolders', expectedAssertion: 'Gate returns SodQuarantineController (CAB-SOD-02)' },
  { id: 'RG-031', category: 'Separation of Duty', condition: 'Signatory holder matches BoardChairHolder', expectedAssertion: 'Gate returns SodBoardOfficerConflict (CAB-SOD-03)' },
  { id: 'RG-032', category: 'Separation of Duty', condition: 'Signatory holder matches BoardSecretaryHolder', expectedAssertion: 'Gate returns SodBoardOfficerConflict (CAB-SOD-03)' },
  { id: 'RG-033', category: 'Separation of Duty', condition: 'Signatory was controller in Epoch E-1, not E+0', expectedAssertion: 'Gate passes CAB-SOD-02 (epoch-isolated)' },
  { id: 'RG-034', category: 'Diagnostics', condition: 'Gate failure diagnostic generated', expectedAssertion: 'Raw HolderIds suppressed; roles emitted' },
  { id: 'RG-035', category: 'Invariant Decoupling', condition: 'Environmental breach tripped (A5)', expectedAssertion: 'Board pack digest remains byte-for-byte identical' },
  { id: 'RG-036', category: 'Invariant Decoupling', condition: 'Environmental breach tripped (A5)', expectedAssertion: 'Gate immediately transitions to Blocked' },
  { id: 'RG-037', category: 'Canonical Wire', condition: 'Signatory minimum transitions Approved -> Qualified', expectedAssertion: 'Recomputed pack digest alters byte-for-byte' },
  { id: 'RG-038', category: 'Canonical Wire', condition: 'Signatory set alters members', expectedAssertion: 'Recomputed pack digest alters byte-for-byte' },
  { id: 'RG-039', category: 'Canonical Wire', condition: 'New evidence event ingested', expectedAssertion: 'CurrentEvidenceDigest alters byte-for-byte' },
  { id: 'RG-040', category: 'Canonical Wire', condition: 'Non-adopted pack serialized with Withheld', expectedAssertion: 'Format accepted; length prefix is 0' },
  { id: 'RG-041', category: 'Canonical Wire', condition: 'Non-adopted pack serialized with Approved', expectedAssertion: 'Canonical builder returns false' },
  { id: 'RG-042', category: 'Canonical Wire', condition: 'Evidence digest has length 31 bytes', expectedAssertion: 'Canonical builder returns false' },
  { id: 'RG-043', category: 'Golden Vector', condition: 'Cross-system comparison with Board Tool / Wolfram', expectedAssertion: 'Exact SHA-256 match over wire bytes' },
  { id: 'RG-044', category: 'Invariant Decoupling', condition: 'Board decision transitions Adopted -> Deferred', expectedAssertion: 'Pack digest recomputed under M8a rules' },
  { id: 'M7-001', category: 'Clearance Ingestion', condition: 'Issued by ROLE-SECURITY-OFFICER', expectedAssertion: 'HTTP 200 OK / Grant Committed' },
  { id: 'M7-002', category: 'Clearance Ingestion', condition: 'Issued by ROLE-BOARD-CHAIR', expectedAssertion: 'Rejected fail-closed (HTTP 400)' },
  { id: 'M7-003', category: 'Clearance Ingestion', condition: 'Target plane is PublicTransparency', expectedAssertion: 'Rejected fail-closed (HTTP 400)' },
  { id: 'M7-004', category: 'Clearance Ingestion', condition: 'Target plane is invalid enum value', expectedAssertion: 'Rejected fail-closed (HTTP 400)' },
  { id: 'M7-005', category: 'Clearance Ingestion', condition: 'Prerequisite S1 is false', expectedAssertion: 'Rejected fail-closed (HTTP 400)' },
  { id: 'M7-006', category: 'Clearance Ingestion', condition: 'Expiry duration is 8 hours 1 minute', expectedAssertion: 'Rejected (S9 violation: HTTP 400)' },
  { id: 'M7-007', category: 'Clearance Lifecycle', condition: 'TrustedTime >= ExpiryTimestampUtc', expectedAssertion: 'HasConfirmedClearance returns false' },
  { id: 'M7-008', category: 'Clearance Ingestion', condition: 'Duplicate GrantSequence ingested', expectedAssertion: 'Rejected (Anti-replay violation)' },
  { id: 'M7-009', category: 'Clearance Ingestion', condition: 'GrantTimestampUtc <= LastClearanceUtc', expectedAssertion: 'Rejected (Timestamp monotonicity violation)' },
  { id: 'M7-010', category: 'Clearance Lifecycle', condition: 'Security Officer key revoked post-issuance', expectedAssertion: 'HasConfirmedClearance returns false' },
  { id: 'M7-011', category: 'Clearance Lifecycle', condition: 'Deployment validity window expires', expectedAssertion: 'HasConfirmedClearance returns false' },
  { id: 'M7-012', category: 'Clearance Lifecycle', condition: 'Registry rotates post-grant', expectedAssertion: 'Affected clearance invalidated' },
  { id: 'M7-013', category: 'Clearance Decoupling', condition: 'PreviewReleaseGate is Blocked', expectedAssertion: 'Clearance ingestion independent of gate' },
  { id: 'M7-014', category: 'Clearance Dispatch', condition: 'Subsystem destroyed before async queue runs', expectedAssertion: 'TWeakObjectPtr prevents invalid memory access' },
  { id: 'M7-015', category: 'Clearance Dispatch', condition: 'Operational envelope contains control chars', expectedAssertion: 'SanitizeDiagnostic scrubs raw escapes' },
  { id: 'M7-016', category: 'Clearance Lifecycle', condition: 'Ingestion fails signature check', expectedAssertion: 'Zero state committed; no broadcast sent' },
  { id: 'AT-01', category: 'Negative Testing', condition: 'Signature bit flipped on valid submission', expectedAssertion: 'RPC returns HTTP 400 SIGNATURE_INVALID' },
  { id: 'AT-06', category: 'Negative Testing', condition: 'Replay of previous event sequence', expectedAssertion: 'RPC returns HTTP 409 SEQUENCE_VIOLATION' },
  { id: 'AT-07', category: 'Negative Testing', condition: 'Sequence gap ingested (Sequence N+2)', expectedAssertion: 'RPC returns HTTP 400 SEQUENCE_GAP_REJECTED' },
];

export const SNOWY2_POSTMAN_PROMPT = `=== POSTMAN AI EXECUTION PROMPT (EXTERNAL RUNNER ADVISED FOR ZERO-JS POLICY) ===
You are acting as the Sovereign Compliance Verification Agent for OMNI-333 / Snowy 2.0.
Load the OMNI-333 Sovereign Governance Environment and execute the collection against the live Supabase project and Digital Twin C++ API bridge ONLY after a human operator supplies real JWT secrets and confirms Plane B DDL.
Operating Constraints:
1. Do not mock any response or create synthetic mock servers. HTTPS TLS 1.3 only.
2. Under OMNI-333 Zero-JavaScript Postman policy, move Ed25519 signing and hash assertions to external TypeScript/Python runners.
3. Ingest events sequentially starting from CURRENT_SEQUENCE. Read PREVIOUS_HASH and assert hash_self updates on HTTP 200.
4. For negative tests (AT-01, AT-06, AT-07), assert HTTP 400/409, expected governance rejection codes, and unchanged DB sequence.
5. Evaluate RG-001..RG-044 and M7-001..M7-016. Verify environmental escalation blocks release while keeping canonical board pack digest identical.
6. Halt immediately on first failure and report exact response body. Never fabricate credentials or bypass checks.
=== END PROMPT ===`;

export const SNOWY2_CONSOLIDATED_DECLARATION = {
  nativeCppStatus: 'RECONCILED_UNCOMPILED (UBT & Catch2 NOT_EXECUTED; Snowy2Canonical.cpp truncated at BuildCanonicalEventBytes)',
  supabaseDdlStatus: 'NOT_EXECUTED (Read-only catalog baseline documented; omni333_hardening.sql prepared for human DB admin)',
  postmanStatus: 'BLOCKED_FAIL_CLOSED (3 JWT secrets empty; Zero-JS policy conflict flagged; 6 of 8 test seeds mismatched against listed pubkeys)',
  wolframStatus: 'LOCAL_NODE_CRYPTO_PARITY_VERIFIED / REMOTE_WOLFRAM_CLOUD_PENDING_APPID',
  gatePosture: 'BLOCKED_FAIL_CLOSED | HUMAN_CAB_ONLY | NO_GO_FOR_PRODUCTION | productionAuthority=false',
};

export const SNOWY2_WOLFRAM_EXPRESSIONS: Snowy2WolframExpression[] = [
  {
    id: 'kirsch-elastic',
    title: 'Kirsch Elastic Radial Displacement (Section 2.1)',
    purpose: 'Cross-check u_r = P0 R (1 + nu) / E and implied overburden cover depth.',
    wolframCode: `(* Snowy 2.0 Kirsch Sanity Check *)
p0 = 142850; (* Pa *)
R = 4.5;     (* m *)
nu = 0.22;
E = 25*10^9; (* Pa *)
urMeters = p0 * R * (1 + nu) / E // N
urMicrons = urMeters * 10^6
overburdenMinM = p0 / 28000. (* gamma = 28 kN/m^3 *)
overburdenMaxM = p0 / 20000. (* gamma = 20 kN/m^3 *)
deepTunnelHolds = overburdenMinM >= 2 R`,
  },
  {
    id: 'ed25519-torsion',
    title: 'Ed25519 Prime Field & N1 Small-Order Torsion Check',
    purpose: 'Verify y < 2^255 - 19 and reject the 5 small-order points (Order 1, 2, 4, 8a, 8b).',
    wolframCode: `p = 2^255 - 19;
yFromLE[hex_String] := FromDigits[Reverse[IntegerDigits[FromDigits[hex, 16], 256, 32]], 256] ~BitAnd~ (2^255 - 1);
order8a = yFromLE["26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"];
order8b = yFromLE["c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"];
{order8a + order8b == p, order8a < p, order8b < p} (* {True, True, True} *)`,
  },
  {
    id: 'rg043-sha256',
    title: 'RG-043 Board-Pack Canonical SHA-256 Parity',
    purpose: 'Cross-check SHA-256 over exact Snowy2Internal::BuildBoardPackBytes output.',
    wolframCode: `(* Replace hexBytes with live wire bytes from POST /api/snowy2/wolfram-verify *)
u32BE[n_Integer] := IntegerDigits[n, 256, 4];
blob[bytes_List] := Join[u32BE[Length[bytes]], bytes];
tagBytes = ToCharacterCode["SNOWY2/BOARD_PACK/v1", "UTF-8"];
emptySha256 = Hash[ByteArray[{}], "SHA256", "HexString"] (* e3b0c442... *)
testSha256 = Hash["test", "SHA256", "HexString"]          (* 9f86d081... *)
twoSha256 = Hash["2", "SHA256", "HexString"]              (* d4735e3a... *)`,
  },
  {
    id: 'ticks-utc',
    title: 'FDateTime::GetTicks() 100 ns UTC Epoch Parity',
    purpose: 'Match Unreal Engine FDateTime ticks since 0001-01-01T00:00:00Z.',
    wolframCode: `epoch0001 = DateObject[{1, 1, 1, 0, 0, 0}, TimeZone -> 0];
unixEpoch = DateObject[{1970, 1, 1, 0, 0, 0}, TimeZone -> 0];
unixOffsetTicks = Round[QuantityMagnitude[unixEpoch - epoch0001, "Seconds"]] * 10^7
(* 621355968000000000 *)
toUnrealTicks[iso_String] := unixOffsetTicks + Round[UnixTime[DateObject[iso, TimeZone -> 0]] * 10^7]`,
  },
];
