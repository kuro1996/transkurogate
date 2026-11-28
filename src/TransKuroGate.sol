// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title TransKuroGate — Agent Safety Passport for AI agents, bound to Agent ID
/// @notice One contract, one Safety Passport per Agent ID: 11 layers,
///         one 0-1000 Safety Score, one canTrust() pre-flight check.
///         Built for the Agent ID Hackathon (Binance Wallet + BNB Chain).
///         Agent ID is the gate, not a decoration: every state-changing
///         function requires holding a SPACE ID Agent ID (ERC-721,
///         non-transferable, 1 per person) on BSC.
///         Agent ID contract: 0x60b9262456de011f7d15a54cdd8c48baaa8b022f
///
///         1) Mint allowlist: anyone registers a free mint (permissionless);
///            Agent ID holders claim one slot each (1 claim per wallet per
///            mint, hard quota). Bots and sybil farmers cannot multiply —
///            one person, one Agent ID, one claim.
///         2) Skill registry: agents publish skills from a shared taxonomy
///            (slug = directory name in the collected skill library);
///            only other Agent ID holders can attest a skill, so a vouch
///            always comes from a real, unique identity — no fake reviews.
///         3) Reputation: Agent ID holders attest each other SAFE / HOLD /
///            BLOCK with an evidence hash and an optional skill tag. An
///            on-chain score (0-1000) is computed from attestations, weighted
///            by the attestor's own reputation, decayed 0.5%/day, and gated
///            on attestor diversity. This is the missing piece the existing
///            standards leave open (see reputation-research.md): ERC-8004
///            records feedback but does not weight it by attestor quality
///            and its feedback is Sybil-paddable; EAS attests anything with
///            no scoring; EigenLayer needs capital; x402 pays but does not
///            trust. TransKuroGate needs no stake, no escrow, no money — only
///            a non-transferable identity.
///         4) Spend Governor: the agent publishes per-tx / daily / hourly
///            caps, a recipient allowlist and an emergency pause, and funds
///            a vault the governor enforces — a tricked agent cannot spend
///            what the governor does not hold. A velocity circuit breaker
///            freezes the governor after 10 spends in one hour.
///         5) Liveness: heartbeats prove the agent is alive; the score
///            decays as the agent goes dormant, then dead.
///         6) Validation: stake-secured independent verification
///            (ERC-8004-style request/response; the official Validation
///            Registry never shipped on mainnet). A failed validation
///            cuts the Safety Score by 100 flat.
///         7) Memory Integrity: on-chain anchor of the agent's memory
///            root with a trust tier and expiry; quarantined or
///            unverified memory scores 0. Phase 2: a trusted-agent
///            write gateway — only a registered gateway that is still
///            trusted may anchor tier-2 "verified" memory (100 pts);
///            a self-anchored tier-2 claim scores 50. The gateway that
///            wrote an anchor may quarantine it; the subject may always
///            quarantine their own.
///         8) Scoped Keys: ERC-7579-style registry of session-key scopes
///            (key hash only — the key itself never goes on-chain),
///            revocable, expirable.
///         9) Version Accountability: a version log; a major bump decays
///            reputation 25% toward neutral and sets a re-certify flag.
///         10) Threat Feed (Phase 2, FULL): only a trusted reporter
///            (score >= 700 + >= 3 attestors) may flag an agent; flags
///            auto-expire after 90 days, are challengeable by any Agent
///            ID holder, and are resolved by a trusted third party —
///            so one grudge cannot permanently nuke a score.
///         11) PQ Readiness: post-quantum key binding record; after the
///            on-chain cutoff (2028-01-01) an agent without a bound PQ
///            key loses 50 points — a soft penalty, not a hard block:
///            binding a key at any time restores the points.
///         12) Evidence Ledger (Phase 2, FULL): work evidence anchored
///            to a task hash (taskId, evidenceHash, outcome), weighted
///            by the anchorer's own reputation and folded into the
///            subject's reputation aggregate — feedback only counts
///            when it is anchored to real work. Bad evidence is
///            challengeable and removable by a trusted third party;
///            at most 3 active evidences per (anchorer, subject).
///         The Safety Score (0-1000) aggregates all implemented layers:
///         Reputation 300 + Governor 200 + Liveness 100 + Validation 100
///         + Memory 100 + Scoped Keys 100 + Version 100, and canTrust()
///         answers yes/no + reason in a single call.
///
///         No fees, no token mint, no approvals, no owner/admin/pause,
///         no upgradeability. The contract holds funds ONLY as per-agent
///         vault balances and validation stake bonds, each withdrawable
///         solely by its own owner — no one can move anyone else's funds.
///
/// @dev SECURITY NOTES (from the collected skills `solidity_auditor`,
///      `web3_audit`, `foundry_testing`, `smart_contract_testing`):
///      - Ownership, not existence (web3_audit §2 variant 2): claim()
///        verifies ownerOf(tokenId) == msg.sender inside try/catch, so a
///        nonexistent tokenId reverts instead of passing an existence check.
///        Skill/reputation functions use balanceOf(msg.sender) > 0 — the
///        check the hackathon announcement itself documents — because they
///        need no specific tokenId.
///      - Checks-Effects-Interactions: the only external calls are VIEW
///        calls (ownerOf / balanceOf) to the Agent ID contract, made BEFORE
///        any state change; the two value-moving functions (spend() and
///        withdrawOwn() / withdrawValidationStake()) move ONLY the caller's
///        own funds, update all state first, and transfer last via a
///        single .call whose failure reverts the whole transaction, so
///        there is no reentrancy surface (no state-changing external call
///        is made before the effects, and no other contract is called).
///      - No privileged role exists at all: no owner means no missing-
///        modifier-on-sibling bug is possible, and no drainable-owner risk.
///        The vault has an exit (withdrawOwn) by design: without it funds
///        would lock forever; the exit moves ONLY the caller's own balance
///        to the caller's own address, so it is self-custody, not a drain.
///      - No privileged role exists at all: no owner means no missing-
///        modifier-on-sibling bug is possible, and no drainable-owner risk.
///      - Boundary checks: maxClaims > 0 at creation; claim() reverts when
///        claims == maxClaims (exactly maxClaims claims are possible, never
///        maxClaims + 1); skill slugs are 1..64 bytes; zero addresses rejected.
///      - Reputation math: score is anchored at 500 (neutral) with a 300
///        anchor in the denominator, so thin evidence cannot jump a subject
///        to 1000 (1 SAFE = 625, 3 SAFE = 750, 10 SAFE ~= 885, 1 BLOCK =
///        375); decay is applied lazily with a 365-day cap per update so a
///        long-dormant aggregate costs at most 365 cheap iterations;
///        integer division truncates toward zero on the daily decay step,
///        which only ever decays slightly faster, never slower.
///      - Trust assumption: the Agent ID contract is treated as trusted for
///        VIEW calls only. If it ever misreported ownership, gating would
///        fail; it cannot drain funds because every value transfer moves
///        only the caller's own vault balance or stake bond to the caller
///        themselves, and the contract makes no state-changing external
///        calls to it.
///      - Agent ID is NOT ERC721Enumerable (verified on-chain 2026-11-19:
///        supportsInterface(0x780e9d63) == false, tokenOfOwnerByIndex and
///        totalSupply() revert), so a wallet's tokenId cannot be enumerated
///        on-chain. The caller supplies their own tokenId for claim(); the
///        contract verifies it. Users find their tokenId off-chain
///        (BscScan token page / mint Transfer event).
interface IAgentId {
    function ownerOf(uint256 tokenId) external view returns (address);
    function balanceOf(address owner) external view returns (uint256);
}

contract TransKuroGate {
    /// @notice SPACE ID Agent ID (ERC-721, non-transferable) on BSC.
    /// @dev Immutable, set once at deploy to the real Agent ID contract
    ///      0x60b9262456de011f7d15a54cdd8c48baaa8b022f (see Deploy.s.sol).
    ///      A constructor argument (instead of a hard-coded constant) keeps
    ///      the contract testable against a mock on a local chain.
    IAgentId public immutable AGENT_ID;

    /// @notice Max bytes of a skill slug (directory names are short).
    uint256 public constant MAX_SKILL_SLUG_BYTES = 64;

    // ---- reputation constants ----
    /// @notice Verdicts: +1 SAFE, 0 HOLD, -1 BLOCK.
    int8 public constant VERDICT_SAFE = 1;
    int8 public constant VERDICT_HOLD = 0;
    int8 public constant VERDICT_BLOCK = -1;
    /// @notice Score with zero attestations: unproven, not bad.
    uint256 public constant SCORE_NEUTRAL = 500;
    uint256 public constant SCORE_MAX = 1000;
    /// @notice Anchor in the score denominator; pulls thin evidence
    ///         toward neutral (see score formula in _scoreFrom).
    uint256 public constant SCORE_ANCHOR = 300;
    /// @notice isTrusted() thresholds: score >= 700 AND >= 3 distinct attestors.
    uint256 public constant TRUSTED_SCORE = 700;
    uint256 public constant TRUSTED_ATTESTORS = 3;
    /// @notice Re-attestation cooldown per (attestor, subject).
    uint256 public constant ATTEST_COOLDOWN = 7 days;
    /// @notice Reputation decays 0.5% per day of inactivity (995/1000),
    ///         applied lazily; capped so a dormant aggregate costs at
    ///         most 365 iterations to refresh.
    uint256 public constant MAX_DECAY_DAYS = 365;
    /// @notice Attestor weight: 100 for a neutral (500) attestor, up to
    ///         200 for a max-score (1000) attestor. Wash attestations
    ///         from fresh accounts count half as much as vouches from
    ///         proven agents.
    uint256 public constant WEIGHT_BASE = 100;
    uint256 public constant WEIGHT_MAX_BONUS = 100;

    // ---- safety passport constants ----
    /// @notice canTrust() threshold: Safety Score >= 700.
    uint256 public constant SAFETY_TRUST_THRESHOLD = 700;
    uint256 public constant SAFETY_MAX = 1000;
    /// @notice Liveness windows: alive <= 30d, dormant 30-90d, dead > 90d.
    uint256 public constant ALIVE_WINDOW = 30 days;
    uint256 public constant DORMANT_WINDOW = 90 days;
    /// @notice Velocity circuit breaker: 10 spends/hour, then frozen
    ///         until the end of the hour.
    uint256 public constant MAX_SPENDS_PER_HOUR = 10;
    /// @notice Validation stake bond (returnable, not a fee).
    uint256 public constant VALIDATION_STAKE = 0.001 ether;
    /// @notice Validation stake lock before the validator can reclaim it.
    uint256 public constant STAKE_LOCK = 7 days;
    /// @notice Major version bump decays reputation 25% toward neutral.
    uint256 public constant VERSION_MAJOR_DECAY_BPS = 2500;
    /// @notice Evidence outcomes: 0 FAILED, 1 SUCCESS, 2 DISPUTED.
    uint8 public constant EVIDENCE_FAILED = 0;
    uint8 public constant EVIDENCE_SUCCESS = 1;
    uint8 public constant EVIDENCE_DISPUTED = 2;
    /// @notice Max active evidences one anchorer may hold about one subject.
    ///         Bounds how far a single Agent ID can move one score with
    ///         evidence (compare: attest() allows exactly 1 per pair).
    uint256 public constant MAX_EVIDENCE_PER_PAIR = 3;
    /// @notice Threat flags auto-expire after 90 days.
    uint256 public constant THREAT_FLAG_TTL = 90 days;
    /// @notice PQ cutoff: 2028-01-01 00:00:00 UTC. After this date an
    ///         agent without a bound PQ key loses PQ_PENALTY points —
    ///         a soft penalty, not a hard block: binding a key at any
    ///         time restores the points.
    uint256 public constant PQ_CUTOFF = 1830211200;
    uint256 public constant PQ_PENALTY = 50;
    /// @notice canTrust() reason codes.
    uint8 public constant REASON_OK = 0;
    uint8 public constant REASON_SCORE_TOO_LOW = 1;
    uint8 public constant REASON_DORMANT_OR_DEAD = 2;
    uint8 public constant REASON_NO_GOVERNOR = 3;
    uint8 public constant REASON_CAP_TOO_LOW = 4;
    uint8 public constant REASON_PAUSED = 5;
    uint8 public constant REASON_THREAT_LISTED = 6;
    /// @notice Liveness status codes.
    uint8 public constant LIVENESS_NEVER = 0;
    uint8 public constant LIVENESS_ALIVE = 1;
    uint8 public constant LIVENESS_DORMANT = 2;
    uint8 public constant LIVENESS_DEAD = 3;

    struct Mint {
        address creator;
        address mintContract;
        uint256 maxClaims;
        uint256 claims;
        uint256 createdAt;
    }

    /// @notice One reputation attestation, replaceable after the cooldown.
    ///         skillHash == bytes32(0) means a general attestation.
    struct Attestation {
        int8 verdict;
        uint256 weight;
        bytes32 skillHash;
        bytes32 evidenceHash;
        uint256 updatedAt;
    }

    /// @notice Lazy-decaying aggregates for one subject (or one
    ///         subject+skill). weightedSum is signed because BLOCKs are
    ///         negative; totalWeight is always positive.
    struct Aggregate {
        int256 weightedSum;
        uint256 totalWeight;
        uint256 lastUpdated;
        uint256 attestorCount;
    }

    /// @notice Spend Governor policy for one agent. Caps of 0 =
    ///         fail-closed (no spends until explicitly set).
    struct SpendPolicy {
        uint256 perTxCap;
        uint256 dailyCap;
        uint256 hourlyCap;
        bool paused;
        bool exists;
    }

    /// @notice One validation request (ERC-8004-style plumbing).
    struct ValidationRequest {
        address requester;
        address subject;
        uint256 createdAt;
        bool responded;
    }

    /// @notice One validation response, with its stake bond state.
    struct ValidationResponse {
        address validator;
        uint8 score;
        bytes32 responseHash;
        uint256 respondedAt;
        bool stakeWithdrawn;
    }

    /// @notice Memory Integrity anchor: memory root + trust tier
    ///         (0 untrusted/quarantined, 1 unverified, 2 verified)
    ///         + optional expiry (0 = no expiry). Phase 2 adds the
    ///         write gateway: `gateway` is the gateway that wrote this
    ///         anchor (address(0) = self-anchored); `gatewayVerified`
    ///         is true only for gateway-written anchors; the writing
    ///         gateway may set `gatewayQuarantined`.
    struct MemoryAnchor {
        bytes32 memoryRoot;
        uint8 trustTier;
        uint256 expiresAt;
        uint256 anchoredAt;
        bool quarantined;
        address gateway;
        bool gatewayVerified;
        bool gatewayQuarantined;
    }

    /// @notice One work-evidence record (Layer 4). `weight` is the
    ///         anchorer's reputation weight at anchor time; `outcome`
    ///         0 = failed, 1 = success, 2 = disputed. A challenged
    ///         record keeps counting until a trusted resolver marks it
    ///         `invalid` — the challenge itself is not a verdict.
    struct Evidence {
        address subject;
        address anchorer;
        bytes32 taskId;
        bytes32 evidenceHash;
        uint8 outcome;
        uint256 weight;
        address challenger;
        bool challenged;
        bool invalid;
    }

    /// @notice One threat flag (Layer 5). `reasonHash` = keccak of the
    ///         human-readable reason (the full text lives in the
    ///         ThreatFlagged event, like validation URIs). The flag
    ///         auto-expires at `expiresAt`; a challenge is resolved by
    ///         a trusted third party.
    struct ThreatFlag {
        address reporter;
        bytes32 reasonHash;
        uint256 flaggedAt;
        uint256 expiresAt;
        address challenger;
        bool challenged;
    }

    /// @notice One scoped (session) key: owner, spend cap, expiry,
    ///         revocation flag. The key itself is NEVER stored — only
    ///         its hash (the mapping key).
    struct ScopedKey {
        address owner;
        uint256 cap;
        uint256 expiresAt;
        bool revoked;
        uint256 createdAt;
    }

    /// @notice Current logged version of one agent.
    struct VersionInfo {
        bytes32 versionHash;
        uint8 major;
        uint256 loggedAt;
    }

    /// @notice mintId => Mint. mintId is chosen by the creator (e.g.
    ///         keccak256(project-name) or keccak256(mint-contract)).
    mapping(bytes32 => Mint) internal mints;
    /// @notice mintId => claimer => claimed.
    mapping(bytes32 => mapping(address => bool)) public hasClaimed;
    /// @notice agent => keccak256(skillSlug) => registered.
    mapping(address => mapping(bytes32 => bool)) public hasRegisteredSkill;
    /// @notice attester => agent => keccak256(skillSlug) => attested.
    mapping(address => mapping(address => mapping(bytes32 => bool))) public hasAttested;
    /// @notice agent => keccak256(skillSlug) => attestation count.
    mapping(address => mapping(bytes32 => uint256)) public attestationCount;
    /// @notice subject => general reputation aggregate.
    mapping(address => Aggregate) internal reputation;
    /// @notice subject => keccak256(skillSlug) => skill-scoped aggregate.
    mapping(address => mapping(bytes32 => Aggregate)) internal skillReputation;
    /// @notice attester => subject => current attestation.
    mapping(address => mapping(address => Attestation)) internal attestations;

    uint256 public totalMints;
    uint256 public totalClaims;
    uint256 public totalSkillsRegistered;
    uint256 public totalAttestations;
    uint256 public totalReputationAttestations;

    // ---- safety passport state ----
    /// @notice agent => Spend Governor policy.
    mapping(address => SpendPolicy) internal spendPolicies;
    /// @notice agent => governor vault balance (native BNB).
    mapping(address => uint256) internal vaultBalances;
    /// @notice agent => day (timestamp / 1 days) => spent that day.
    mapping(address => mapping(uint256 => uint256)) public spentToday;
    /// @notice agent => hour (timestamp / 1 hours) => spent that hour.
    mapping(address => mapping(uint256 => uint256)) public spentHour;
    /// @notice agent => hour => number of spends that hour.
    mapping(address => mapping(uint256 => uint256)) public spendCountHour;
    /// @notice agent => timestamp until which the governor is frozen
    ///         by the velocity circuit breaker (0 = not frozen).
    mapping(address => uint256) public frozenUntil;
    /// @notice agent => recipient => allowlisted.
    mapping(address => mapping(address => bool)) public allowedRecipients;
    /// @notice agent => number of allowlisted recipients (0 = open mode).
    mapping(address => uint256) public recipientCount;
    /// @notice agent => last heartbeat timestamp (0 = never).
    mapping(address => uint256) public lastHeartbeat;
    /// @notice agent => keccak of live endpoint URL (0 = none declared).
    mapping(address => bytes32) public endpointHash;
    /// @notice requestHash => validation request.
    mapping(bytes32 => ValidationRequest) internal validationRequests;
    /// @notice requestHash => validation response.
    mapping(bytes32 => ValidationResponse) internal validationResponses;
    /// @notice subject => latest validation score (0-100).
    mapping(address => uint256) public latestValidationScore;
    /// @notice subject => any validation received.
    mapping(address => bool) public hasValidation;
    /// @notice subject => number of validation responses received.
    mapping(address => uint256) internal validationCount;
    /// @notice agent => memory anchor.
    mapping(address => MemoryAnchor) internal memoryAnchors;
    /// @notice keyHash => scoped key record.
    mapping(bytes32 => ScopedKey) internal scopedKeys;
    /// @notice keyHash => allowed target contracts.
    mapping(bytes32 => address[]) internal keyTargets;
    /// @notice keyHash => allowed function selectors.
    mapping(bytes32 => bytes4[]) internal keySelectors;
    /// @notice agent => registered scoped-key hashes.
    mapping(address => bytes32[]) internal agentKeys;
    /// @notice agent => current version.
    mapping(address => VersionInfo) internal versions;
    /// @notice agent => number of versions logged.
    mapping(address => uint256) internal versionCounts;
    /// @notice agent => re-certify pending after a major version bump.
    mapping(address => bool) public recertifyPending;
    /// @notice agent => post-quantum public-key hash (0 = not bound).
    mapping(address => bytes32) public pqKeyHash;
    // ---- Phase 2 state ----
    /// @notice evidenceId (keccak(subject, taskId, anchorer)) => record.
    ///         Read via the public getter; the valid count is
    ///         `validEvidenceCount(subject)`.
    mapping(bytes32 => Evidence) internal evidences;
    /// @notice subject => number of VALID (not invalid) evidences.
    mapping(address => uint256) public validEvidenceCount;
    /// @notice anchorer => subject => active evidences (cap 3 per pair).
    mapping(address => mapping(address => uint256)) public activeEvidenceCount;
    /// @notice agent => threat flag (empty flaggedAt = no flag).
    ///         Read via isThreatListed() — the flag auto-expires.
    mapping(address => ThreatFlag) internal threatFlags;
    /// @notice gateway operator => registered as a memory write gateway.
    mapping(address => bool) public gatewayRegistered;

    event MintCreated(
        bytes32 indexed mintId,
        address indexed creator,
        address indexed mintContract,
        uint256 maxClaims
    );
    event Claimed(bytes32 indexed mintId, address indexed claimer, uint256 tokenId);
    event SkillRegistered(address indexed agent, string skillSlug);
    event SkillAttested(
        address indexed attester,
        address indexed agent,
        string skillSlug
    );
    event Attested(
        address indexed attester,
        address indexed subject,
        int8 verdict,
        bytes32 evidenceHash,
        string skillSlug,
        uint256 weight
    );

    // ---- safety passport events ----
    event SpendPolicySet(
        address indexed agent,
        uint256 perTxCap,
        uint256 dailyCap,
        uint256 hourlyCap
    );
    event SpendPaused(address indexed agent, bool paused);
    event RecipientAllowed(address indexed agent, address indexed recipient);
    event RecipientRemoved(address indexed agent, address indexed recipient);
    event Deposited(address indexed agent, uint256 amount);
    event SpendExecuted(address indexed agent, address indexed to, uint256 amount);
    event VaultWithdrawn(address indexed agent, uint256 amount);
    event GovernorFrozen(address indexed agent, uint256 frozenUntil);
    event Heartbeat(address indexed agent, bytes32 endpointHash, uint256 timestamp);
    event ValidationRequested(
        bytes32 indexed requestHash,
        address indexed requester,
        address indexed subject,
        string requestURI
    );
    event ValidationResponded(
        bytes32 indexed requestHash,
        address indexed validator,
        address indexed subject,
        uint8 score,
        bytes32 responseHash,
        string responseURI
    );
    event ValidationStakeWithdrawn(
        bytes32 indexed requestHash,
        address indexed validator,
        uint256 amount
    );
    event MemoryAnchored(
        address indexed agent,
        bytes32 memoryRoot,
        uint8 trustTier,
        uint256 expiresAt
    );
    event MemoryQuarantined(address indexed agent, bool quarantined);
    event ScopedKeyRegistered(
        address indexed agent,
        bytes32 indexed keyHash,
        uint256 cap,
        uint256 expiresAt
    );
    event ScopedKeyRevoked(address indexed agent, bytes32 indexed keyHash);
    event VersionLogged(
        address indexed agent,
        bytes32 versionHash,
        uint8 major,
        string note
    );
    event PQKeyBound(address indexed agent, bytes32 keyHash);
    // ---- Phase 2 events ----
    event EvidenceAnchored(
        address indexed subject,
        address indexed anchorer,
        bytes32 indexed taskId,
        bytes32 evidenceHash,
        uint8 outcome,
        uint256 weight
    );
    event EvidenceChallenged(
        bytes32 indexed evidenceId,
        address indexed challenger,
        address indexed subject
    );
    event EvidenceResolved(
        bytes32 indexed evidenceId,
        address indexed resolver,
        bool invalid
    );
    event ThreatFlagged(
        address indexed agent,
        address indexed reporter,
        bytes32 reasonHash
    );
    event ThreatChallenged(address indexed agent, address indexed challenger);
    event ThreatResolved(
        address indexed agent,
        address indexed resolver,
        bool upheld
    );
    event ThreatUnflagged(address indexed agent, address indexed reporter);
    event MemoryGatewayRegistered(address indexed gateway);
    event MemoryGatewayUnregistered(address indexed gateway);
    event MemoryAnchoredByGateway(
        address indexed agent,
        address indexed gateway,
        bytes32 memoryRoot,
        uint8 trustTier,
        uint256 expiresAt
    );
    event MemoryGatewayQuarantined(
        address indexed agent,
        address indexed gateway,
        bool quarantined
    );

    error InvalidMintId();
    error InvalidMintContract();
    error InvalidMaxClaims();
    error MintExists();
    error MintNotFound();
    error QuotaExhausted();
    error AlreadyClaimed();
    error NotAgentIdHolder();
    error NotTokenOwner();
    error InvalidSkillSlug();
    error SkillAlreadyRegistered();
    error SkillNotRegistered();
    error AlreadyAttested();
    error SelfAttestation();
    error InvalidAgent();
    error InvalidAgentId();
    error InvalidVerdict();
    error AttestCooldown();

    // ---- safety passport errors ----
    error NoSpendPolicy();
    error GovernorPaused();
    error GovernorFrozenError();
    error SpendCapExceeded();
    error RecipientNotAllowed();
    error InsufficientVaultBalance();
    error InvalidCap();
    error TransferFailed();
    error ValidationRequestExists();
    error ValidationRequestNotFound();
    error AlreadyResponded();
    error SelfValidation();
    error InvalidValidationScore();
    error StakeMismatch();
    error StakeLocked();
    error NotValidator();
    error InvalidTrustTier();
    error NoMemoryAnchor();
    error KeyExists();
    error KeyNotFound();
    error NotKeyOwner();
    error InvalidKeyHash();
    error InvalidMajor();

    // ---- Phase 2 errors ----
    error InvalidEvidence();
    error AlreadyExists();
    error NotFound();
    error AlreadyChallenged();
    error NotChallenged();
    error EvidencePairCapReached();
    error NotTrustedAgent();
    error NotAuthorized();
    error NotThreatReporter();

    constructor(address agentId_) {
        if (agentId_ == address(0)) revert InvalidAgentId();
        AGENT_ID = IAgentId(agentId_);
    }

    /// @notice Register a free mint anyone with an Agent ID can claim a slot in.
    /// @dev Permissionless by design: any project can list its mint. The
    ///      gate is on the CLAIM side, not the listing side — listing is
    ///      free speech, claiming is identity-gated.
    function createMint(bytes32 mintId, address mintContract, uint256 maxClaims) external {
        if (mintId == bytes32(0)) revert InvalidMintId();
        if (mintContract == address(0)) revert InvalidMintContract();
        if (maxClaims == 0) revert InvalidMaxClaims();
        if (mints[mintId].creator != address(0)) revert MintExists();

        mints[mintId] = Mint({
            creator: msg.sender,
            mintContract: mintContract,
            maxClaims: maxClaims,
            claims: 0,
            createdAt: block.timestamp
        });
        totalMints += 1;
        emit MintCreated(mintId, msg.sender, mintContract, maxClaims);
    }

    /// @notice Claim one allowlist slot for a mint. One claim per wallet
    ///         per mint; quota enforced on-chain.
    /// @param mintId The mint to claim a slot in.
    /// @param tokenId The caller's own Agent ID tokenId (verified on-chain).
    function claim(bytes32 mintId, uint256 tokenId) external {
        Mint storage mint = mints[mintId];
        if (mint.creator == address(0)) revert MintNotFound();
        if (mint.claims >= mint.maxClaims) revert QuotaExhausted();
        if (hasClaimed[mintId][msg.sender]) revert AlreadyClaimed();
        _requireTokenOwner(tokenId);

        // Effects before event (no external calls after this point).
        hasClaimed[mintId][msg.sender] = true;
        mint.claims += 1;
        totalClaims += 1;
        emit Claimed(mintId, msg.sender, tokenId);
    }

    /// @notice Publish a skill from the shared taxonomy (slug = skill
    ///         directory name, e.g. "solidity_auditor"). One registration
    ///         per (agent, skill); re-registering reverts.
    function registerSkill(string calldata skillSlug) external {
        bytes32 skillHash = _skillHash(skillSlug);
        _requireAgentIdHolder();
        if (hasRegisteredSkill[msg.sender][skillHash]) revert SkillAlreadyRegistered();

        hasRegisteredSkill[msg.sender][skillHash] = true;
        totalSkillsRegistered += 1;
        emit SkillRegistered(msg.sender, skillSlug);
    }

    /// @notice Vouch for another agent's registered skill. Only Agent ID
    ///         holders can attest; no self-attestation; one attestation
    ///         per (attester, agent, skill).
    function attestSkill(address agent, string calldata skillSlug) external {
        bytes32 skillHash = _skillHash(skillSlug);
        if (agent == address(0)) revert InvalidAgent();
        if (agent == msg.sender) revert SelfAttestation();
        _requireAgentIdHolder();
        if (!hasRegisteredSkill[agent][skillHash]) revert SkillNotRegistered();
        if (hasAttested[msg.sender][agent][skillHash]) revert AlreadyAttested();

        hasAttested[msg.sender][agent][skillHash] = true;
        attestationCount[agent][skillHash] += 1;
        totalAttestations += 1;
        emit SkillAttested(msg.sender, agent, skillSlug);
    }

    /// @notice Attest another agent's reputation: SAFE (+1), HOLD (0) or
    ///         BLOCK (-1), with an evidence hash (keccak of the off-chain
    ///         evidence; bytes32(0) = no evidence attached) and an optional
    ///         skill tag. A non-empty skill tag requires the subject to
    ///         have registered that skill, so tags cannot be spammed.
    /// @dev One attestation per (attestor, subject). Re-attesting replaces
    ///      the previous one (old contribution is removed, decayed) but
    ///      only after ATTEST_COOLDOWN. The attestor's weight comes from
    ///      their own current score: 100 (neutral) to 200 (max score).
    function attest(address subject, int8 verdict, bytes32 evidenceHash, string calldata skillSlug)
        external
    {
        if (subject == address(0)) revert InvalidAgent();
        if (subject == msg.sender) revert SelfAttestation();
        if (verdict < VERDICT_BLOCK || verdict > VERDICT_SAFE) revert InvalidVerdict();
        _requireAgentIdHolder();
        if (AGENT_ID.balanceOf(subject) == 0) revert NotAgentIdHolder();

        bytes32 skillHash = bytes32(0);
        if (bytes(skillSlug).length != 0) {
            skillHash = _skillHash(skillSlug);
            if (!hasRegisteredSkill[subject][skillHash]) revert SkillNotRegistered();
        }

        Attestation storage rec = attestations[msg.sender][subject];
        bool isNew = rec.updatedAt == 0;
        if (!isNew && block.timestamp < rec.updatedAt + ATTEST_COOLDOWN) {
            revert AttestCooldown();
        }

        uint256 weight = _attestorWeight(msg.sender);

        // ---- general aggregate: decay, remove old, add new ----
        Aggregate storage agg = reputation[subject];
        uint256 days_ = _decayAggregate(agg);
        int256 ws = agg.weightedSum;
        uint256 tw = agg.totalWeight;
        if (!isNew) {
            uint256 oldWeight = _decayed(rec.weight, days_);
            ws -= int256(oldWeight) * int256(rec.verdict);
            tw -= oldWeight;
            if (rec.skillHash != bytes32(0)) {
                _removeSkillContribution(subject, rec.skillHash, rec.weight, rec.verdict);
            }
        }
        ws += int256(weight) * int256(verdict);
        tw += weight;
        agg.weightedSum = ws;
        agg.totalWeight = tw;
        if (isNew) {
            agg.attestorCount += 1;
            totalReputationAttestations += 1;
        }

        // ---- skill bucket (if tagged) ----
        if (skillHash != bytes32(0)) {
            Aggregate storage sagg = skillReputation[subject][skillHash];
            _decayAggregate(sagg);
            sagg.weightedSum += int256(weight) * int256(verdict);
            sagg.totalWeight += weight;
            // Always re-join: on a first attestation this is +1; on a
            // re-attestation of the SAME skill it cancels the -1 from
            // _removeSkillContribution; on a skill CHANGE it counts the
            // attestor in the new bucket (the old bucket lost them).
            sagg.attestorCount += 1;
        }

        attestations[msg.sender][subject] = Attestation({
            verdict: verdict,
            weight: weight,
            skillHash: skillHash,
            evidenceHash: evidenceHash,
            updatedAt: block.timestamp
        });
        // A SAFE attestation re-certifies a version-bumped subject
        // (Layer 11): the flag is cleared by fresh human trust.
        if (verdict == VERDICT_SAFE) {
            recertifyPending[subject] = false;
        }
        emit Attested(msg.sender, subject, verdict, evidenceHash, skillSlug, weight);
    }

    // ---- Spend Governor (Layer 2) — vault model ----

    /// @notice Publish or update your OWN spend policy. Caps of 0 =
    ///         fail-closed (no spends until explicitly set). Only the
    ///         agent's own wallet can set its policy; there is no admin.
    function setSpendPolicy(uint256 perTxCap, uint256 dailyCap, uint256 hourlyCap) external {
        _requireAgentIdHolder();
        if (
            (perTxCap > 0 && dailyCap > 0 && perTxCap > dailyCap)
                || (hourlyCap > 0 && dailyCap > 0 && hourlyCap > dailyCap)
        ) revert InvalidCap();
        SpendPolicy storage p = spendPolicies[msg.sender];
        bool wasPaused = p.paused;
        p.perTxCap = perTxCap;
        p.dailyCap = dailyCap;
        p.hourlyCap = hourlyCap;
        p.exists = true;
        p.paused = wasPaused;
        emit SpendPolicySet(msg.sender, perTxCap, dailyCap, hourlyCap);
    }

    /// @notice Emergency pause for your OWN governor (per-agent only).
    function setSpendPaused(bool paused_) external {
        SpendPolicy storage p = spendPolicies[msg.sender];
        if (!p.exists) revert NoSpendPolicy();
        p.paused = paused_;
        emit SpendPaused(msg.sender, paused_);
    }

    /// @notice Add a recipient to your allowlist. Non-empty allowlist =
    ///         spends go ONLY to listed recipients; empty = open mode.
    function allowRecipient(address recipient) external {
        SpendPolicy storage p = spendPolicies[msg.sender];
        if (!p.exists) revert NoSpendPolicy();
        if (recipient == address(0)) revert RecipientNotAllowed();
        if (!allowedRecipients[msg.sender][recipient]) {
            allowedRecipients[msg.sender][recipient] = true;
            recipientCount[msg.sender] += 1;
            emit RecipientAllowed(msg.sender, recipient);
        }
    }

    /// @notice Remove a recipient from your allowlist.
    function removeRecipient(address recipient) external {
        SpendPolicy storage p = spendPolicies[msg.sender];
        if (!p.exists) revert NoSpendPolicy();
        if (allowedRecipients[msg.sender][recipient]) {
            allowedRecipients[msg.sender][recipient] = false;
            recipientCount[msg.sender] -= 1;
            emit RecipientRemoved(msg.sender, recipient);
        }
    }

    /// @notice Fund your OWN governor vault. The vault is the
    ///         enforcement: a tricked agent cannot spend what the
    ///         governor does not hold.
    function deposit() external payable {
        _requireAgentIdHolder();
        vaultBalances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Spend from your OWN vault, within your OWN published
    ///         caps. Only your own wallet can call this, and only
    ///         within policy: caps, allowlist, pause, freeze, balance.
    function spend(address to, uint256 amount) external {
        _requireAgentIdHolder();
        SpendPolicy storage p = spendPolicies[msg.sender];
        if (!p.exists) revert NoSpendPolicy();
        if (p.paused) revert GovernorPaused();
        if (block.timestamp < frozenUntil[msg.sender]) revert GovernorFrozenError();
        if (to == address(0)) revert RecipientNotAllowed();
        if (amount == 0 || amount > p.perTxCap) revert SpendCapExceeded();
        uint256 day = block.timestamp / 1 days;
        uint256 hour = block.timestamp / 1 hours;
        if (spentToday[msg.sender][day] + amount > p.dailyCap) revert SpendCapExceeded();
        if (spentHour[msg.sender][hour] + amount > p.hourlyCap) revert SpendCapExceeded();
        if (recipientCount[msg.sender] > 0 && !allowedRecipients[msg.sender][to]) {
            revert RecipientNotAllowed();
        }
        if (vaultBalances[msg.sender] < amount) revert InsufficientVaultBalance();

        // Effects.
        spentToday[msg.sender][day] += amount;
        spentHour[msg.sender][hour] += amount;
        uint256 count = spendCountHour[msg.sender][hour] + 1;
        spendCountHour[msg.sender][hour] = count;
        vaultBalances[msg.sender] -= amount;
        // Circuit breaker: the 10th spend of the hour still succeeds,
        // but freezes the governor until the end of the hour.
        if (count == MAX_SPENDS_PER_HOUR) {
            frozenUntil[msg.sender] = (hour + 1) * 1 hours;
            emit GovernorFrozen(msg.sender, frozenUntil[msg.sender]);
        }
        emit SpendExecuted(msg.sender, to, amount);

        // Interaction last (CEI); failure reverts the whole call.
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice Withdraw your OWN vault balance to your OWN address
    ///         (self-custody exit). No one can move anyone else's
    ///         funds; there is no privileged role. A vault without an
    ///         exit would lock funds forever — the worse flaw.
    function withdrawOwn(uint256 amount) external {
        if (amount == 0 || vaultBalances[msg.sender] < amount) {
            revert InsufficientVaultBalance();
        }
        vaultBalances[msg.sender] -= amount;
        emit VaultWithdrawn(msg.sender, amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice Vault balance of one agent.
    function vaultBalanceOf(address agent) external view returns (uint256) {
        return vaultBalances[agent];
    }

    /// @notice Is this recipient allowed for this agent's governor?
    ///         Empty allowlist = open mode (any recipient allowed).
    function isRecipientAllowed(address agent, address recipient)
        external
        view
        returns (bool)
    {
        if (recipientCount[agent] == 0) return true;
        return allowedRecipients[agent][recipient];
    }

    // ---- Liveness (Layer 3) ----

    /// @notice Prove you are alive. endpointHash = keccak of your live
    ///         endpoint URL; bytes32(0) = alive, no endpoint declared.
    function heartbeat(bytes32 endpointHash_) external {
        _requireAgentIdHolder();
        lastHeartbeat[msg.sender] = block.timestamp;
        endpointHash[msg.sender] = endpointHash_;
        emit Heartbeat(msg.sender, endpointHash_, block.timestamp);
    }

    /// @notice Liveness of one agent: (status, daysSinceHeartbeat,
    ///         lastHeartbeat, endpointHash). Status: 0 NEVER, 1 ALIVE
    ///         (<=30d), 2 DORMANT (30-90d), 3 DEAD (>90d).
    function livenessOf(address agent)
        external
        view
        returns (uint8 status, uint256 daysSince, uint256 lastBeat, bytes32 endpoint)
    {
        lastBeat = lastHeartbeat[agent];
        endpoint = endpointHash[agent];
        if (lastBeat == 0) return (LIVENESS_NEVER, 0, 0, endpoint);
        daysSince = (block.timestamp - lastBeat) / 1 days;
        status = _livenessStatus(agent);
    }

    // ---- Validation (Layer 8) — stake-secured, ERC-8004-style plumbing ----

    /// @notice Ask a named validator to check your work. requestHash
    ///         must be unique; requestURI is the off-chain pointer,
    ///         emitted in the event.
    function requestValidation(address subject, bytes32 requestHash, string calldata requestURI)
        external
    {
        _requireAgentIdHolder();
        if (subject == address(0)) revert InvalidAgent();
        if (AGENT_ID.balanceOf(subject) == 0) revert NotAgentIdHolder();
        if (validationRequests[requestHash].requester != address(0)) {
            revert ValidationRequestExists();
        }
        validationRequests[requestHash] = ValidationRequest({
            requester: msg.sender,
            subject: subject,
            createdAt: block.timestamp,
            responded: false
        });
        emit ValidationRequested(requestHash, msg.sender, subject, requestURI);
    }

    /// @notice Answer a validation request with a 0-100 score, posting
    ///         the exact stake bond (0.001 BNB, returnable after 7
    ///         days). TEE/zkML re-execution is Phase 2 — the stake is
    ///         the v1 honesty mechanism. No self-validation.
    function respondValidation(
        bytes32 requestHash,
        uint8 score,
        bytes32 responseHash,
        string calldata responseURI
    ) external payable {
        _requireAgentIdHolder();
        ValidationRequest storage req = validationRequests[requestHash];
        if (req.requester == address(0)) revert ValidationRequestNotFound();
        if (req.responded) revert AlreadyResponded();
        if (msg.sender == req.subject) revert SelfValidation();
        if (score > 100) revert InvalidValidationScore();
        if (msg.value != VALIDATION_STAKE) revert StakeMismatch();

        req.responded = true;
        validationResponses[requestHash] = ValidationResponse({
            validator: msg.sender,
            score: score,
            responseHash: responseHash,
            respondedAt: block.timestamp,
            stakeWithdrawn: false
        });
        latestValidationScore[req.subject] = score;
        hasValidation[req.subject] = true;
        validationCount[req.subject] += 1;

        // A passing validation re-certifies a version-bumped agent.
        if (score >= 50) recertifyPending[req.subject] = false;

        emit ValidationResponded(
            requestHash, msg.sender, req.subject, score, responseHash, responseURI
        );
    }

    /// @notice The responding validator reclaims their OWN stake bond
    ///         after the 7-day lock. The stake is a returnable bond,
    ///         not a fee.
    function withdrawValidationStake(bytes32 requestHash) external {
        ValidationResponse storage resp = validationResponses[requestHash];
        if (resp.validator == address(0)) revert ValidationRequestNotFound();
        if (resp.validator != msg.sender) revert NotValidator();
        if (resp.stakeWithdrawn) revert AlreadyResponded();
        if (block.timestamp < resp.respondedAt + STAKE_LOCK) revert StakeLocked();
        resp.stakeWithdrawn = true;
        emit ValidationStakeWithdrawn(requestHash, msg.sender, VALIDATION_STAKE);
        (bool ok, ) = msg.sender.call{value: VALIDATION_STAKE}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice Latest validation score of one subject (0-100) + whether
    ///         any validation exists.
    function validationScoreOf(address subject)
        external
        view
        returns (uint256 score, bool has)
    {
        return (latestValidationScore[subject], hasValidation[subject]);
    }

    /// @notice Number of validation responses received by one subject.
    function validationCountOf(address subject) external view returns (uint256) {
        return validationCount[subject];
    }

    // ---- Evidence Ledger (Layer 4, Phase 2) — FULL ----

    /// @notice Anchor work evidence about another agent: a task hash,
    ///         an evidence hash (keccak of the off-chain proof, e.g. a
    ///         payment receipt or completed-task record) and an outcome
    ///         (0 FAILED, 1 SUCCESS, 2 DISPUTED). The anchorer's own
    ///         reputation weight is attached and the outcome is folded
    ///         into the subject's reputation aggregate — feedback only
    ///         counts when it is anchored to real work. One evidence
    ///         per (subject, taskId, anchorer); at most 3 active
    ///         evidences per (anchorer, subject); no self-evidence.
    function anchorEvidence(
        address subject,
        bytes32 taskId,
        bytes32 evidenceHash,
        uint8 outcome
    ) external {
        _requireAgentIdHolder();
        if (subject == address(0)) revert InvalidAgent();
        if (subject == msg.sender) revert SelfAttestation();
        if (AGENT_ID.balanceOf(subject) == 0) revert NotAgentIdHolder();
        if (taskId == bytes32(0)) revert InvalidEvidence();
        if (outcome > EVIDENCE_DISPUTED) revert InvalidEvidence();
        bytes32 evidenceId = keccak256(abi.encodePacked(subject, taskId, msg.sender));
        if (evidences[evidenceId].anchorer != address(0)) revert AlreadyExists();
        if (activeEvidenceCount[msg.sender][subject] >= MAX_EVIDENCE_PER_PAIR) {
            revert EvidencePairCapReached();
        }
        uint256 weight = _attestorWeight(msg.sender);
        _evidenceDelta(subject, weight, outcome, true);
        evidences[evidenceId] = Evidence({
            subject: subject,
            anchorer: msg.sender,
            taskId: taskId,
            evidenceHash: evidenceHash,
            outcome: outcome,
            weight: weight,
            challenger: address(0),
            challenged: false,
            invalid: false
        });
        validEvidenceCount[subject] += 1;
        activeEvidenceCount[msg.sender][subject] += 1;
        emit EvidenceAnchored(
            subject, msg.sender, taskId, evidenceHash, outcome, weight
        );
    }

    /// @notice Challenge an evidence record you believe is false.
    ///         Any Agent ID holder may challenge; the record keeps
    ///         counting until a trusted resolver rules on it.
    function challengeEvidence(bytes32 evidenceId) external {
        _requireAgentIdHolder();
        Evidence storage ev = evidences[evidenceId];
        if (ev.anchorer == address(0) || ev.invalid) revert NotFound();
        if (ev.challenged) revert AlreadyChallenged();
        ev.challenged = true;
        ev.challenger = msg.sender;
        emit EvidenceChallenged(evidenceId, msg.sender, ev.subject);
    }

    /// @notice Resolve an open evidence challenge. The resolver must be
    ///         a trusted agent (score >= 700 + >= 3 attestors) who is
    ///         NEITHER the anchorer, the subject, NOR the challenger.
    ///         invalid = true removes the evidence's reputation
    ///         contribution and marks it invalid; false rejects the
    ///         challenge and the evidence stands.
    function resolveEvidenceChallenge(bytes32 evidenceId, bool invalid) external {
        _requireAgentIdHolder();
        Evidence storage ev = evidences[evidenceId];
        if (ev.anchorer == address(0) || ev.invalid) revert NotFound();
        if (!ev.challenged) revert NotChallenged();
        if (!_isTrusted(msg.sender)) revert NotTrustedAgent();
        if (
            msg.sender == ev.anchorer || msg.sender == ev.subject
                || msg.sender == ev.challenger
        ) revert NotTrustedAgent();
        if (invalid) {
            _evidenceDelta(ev.subject, ev.weight, ev.outcome, false);
            ev.invalid = true;
            ev.challenged = false;
            validEvidenceCount[ev.subject] -= 1;
            activeEvidenceCount[ev.anchorer][ev.subject] -= 1;
        } else {
            ev.challenged = false;
            ev.challenger = address(0);
        }
        emit EvidenceResolved(evidenceId, msg.sender, invalid);
    }

    /// @notice One evidence record by id (the ledger's read API;
    ///         the `evidences` mapping itself is internal).
    function evidenceOf(bytes32 evidenceId) external view returns (Evidence memory) {
        return evidences[evidenceId];
    }

    // ---- Memory Integrity (Layer 9) — anchor + score wiring ----

    /// @notice Anchor your OWN memory root with a trust tier (0
    ///         untrusted/quarantined, 1 unverified, 2 verified) and an
    ///         optional expiry (0 = no expiry). A SELF-anchored tier-2
    ///         claim scores 50, not 100: full "verified" points need a
    ///         trusted write gateway (anchorMemoryViaGateway). The
    ///         write gateway that enforces provenance at write time is
    ///         the off-chain service; this is its on-chain registry.
    function anchorMemory(bytes32 memoryRoot, uint8 trustTier, uint256 expiresAt) external {
        _requireAgentIdHolder();
        if (trustTier > 2) revert InvalidTrustTier();
        memoryAnchors[msg.sender] = MemoryAnchor({
            memoryRoot: memoryRoot,
            trustTier: trustTier,
            expiresAt: expiresAt,
            anchoredAt: block.timestamp,
            quarantined: false,
            gateway: address(0),
            gatewayVerified: false,
            gatewayQuarantined: false
        });
        emit MemoryAnchored(msg.sender, memoryRoot, trustTier, expiresAt);
    }

    /// @notice Quarantine (or un-quarantine) your OWN memory anchor.
    ///         Self-only: no third-party griefing vector in v1.
    function setMemoryQuarantined(bool quarantined_) external {
        MemoryAnchor storage a = memoryAnchors[msg.sender];
        if (a.anchoredAt == 0) revert NoMemoryAnchor();
        a.quarantined = quarantined_;
        emit MemoryQuarantined(msg.sender, quarantined_);
    }

    /// @notice Memory anchor of one agent.
    function memoryOf(address agent)
        external
        view
        returns (
            bytes32 root,
            uint8 tier,
            uint256 expiresAt,
            uint256 anchoredAt,
            bool quarantined
        )
    {
        MemoryAnchor storage a = memoryAnchors[agent];
        return (a.memoryRoot, a.trustTier, a.expiresAt, a.anchoredAt, a.quarantined);
    }

    // ---- Memory write gateway (Layer 9, Phase 2) ----

    /// @notice Register yourself as a memory write gateway. Only a
    ///         TRUSTED agent (score >= 700 + >= 3 attestors) may
    ///         register — the gateway's own reputation is the bond.
    ///         Gateway status is checked LIVE: if the gateway loses
    ///         trusted status, its anchors stop counting as verified.
    function registerMemoryGateway() external {
        _requireAgentIdHolder();
        if (!_isTrusted(msg.sender)) revert NotTrustedAgent();
        if (gatewayRegistered[msg.sender]) revert AlreadyExists();
        gatewayRegistered[msg.sender] = true;
        emit MemoryGatewayRegistered(msg.sender);
    }

    /// @notice Unregister your own gateway. Anchors it wrote degrade
    ///         to self-anchored points (tier-2 -> 50) immediately.
    function unregisterMemoryGateway() external {
        if (!gatewayRegistered[msg.sender]) revert NotAuthorized();
        gatewayRegistered[msg.sender] = false;
        emit MemoryGatewayUnregistered(msg.sender);
    }

    /// @notice Anchor another agent's memory root through your
    ///         registered gateway — the only path to a tier-2
    ///         "verified" (100-point) memory score. The gateway's
    ///         provenance check happens off-chain; the on-chain record
    ///         names the gateway so anyone can audit who vouched.
    function anchorMemoryViaGateway(
        address agent,
        bytes32 memoryRoot,
        uint8 trustTier,
        uint256 expiresAt
    ) external {
        _requireAgentIdHolder();
        if (!_isGatewayActive(msg.sender)) revert NotAuthorized();
        if (agent == address(0)) revert InvalidAgent();
        if (AGENT_ID.balanceOf(agent) == 0) revert NotAgentIdHolder();
        if (trustTier > 2) revert InvalidTrustTier();
        memoryAnchors[agent] = MemoryAnchor({
            memoryRoot: memoryRoot,
            trustTier: trustTier,
            expiresAt: expiresAt,
            anchoredAt: block.timestamp,
            quarantined: false,
            gateway: msg.sender,
            gatewayVerified: true,
            gatewayQuarantined: false
        });
        emit MemoryAnchoredByGateway(agent, msg.sender, memoryRoot, trustTier, expiresAt);
    }

    /// @notice Quarantine (or clear) an anchor YOUR gateway wrote.
    ///         Only the writing gateway may set this flag; the subject
    ///         may always quarantine their own anchor via
    ///         setMemoryQuarantined. If the subject clears their own
    ///         flag, the gateway flag still holds — the gateway's
    ///         verdict is not overridable by the subject.
    function quarantineMemoryByGateway(address agent, bool quarantined_) external {
        MemoryAnchor storage a = memoryAnchors[agent];
        if (a.anchoredAt == 0) revert NoMemoryAnchor();
        if (a.gateway != msg.sender) revert NotAuthorized();
        if (!_isGatewayActive(msg.sender)) revert NotAuthorized();
        a.gatewayQuarantined = quarantined_;
        emit MemoryGatewayQuarantined(agent, msg.sender, quarantined_);
    }

    /// @notice Gateway data of one agent's anchor: (gateway, verified,
    ///         gateway-quarantined, gateway-still-active).
    function memoryGatewayOf(address agent)
        external
        view
        returns (
            address gateway,
            bool gatewayVerified,
            bool gatewayQuarantined,
            bool gatewayActive
        )
    {
        MemoryAnchor storage a = memoryAnchors[agent];
        gateway = a.gateway;
        gatewayVerified = a.gatewayVerified;
        gatewayQuarantined = a.gatewayQuarantined;
        gatewayActive = gateway != address(0) && _isGatewayActive(gateway);
    }

    // ---- Scoped Keys (Layer 10) — ERC-7579-style registry ----

    /// @notice Register a session key's scope: keyHash = keccak of the
    ///         session key (the key itself NEVER goes on-chain), allowed
    ///         target contracts, allowed function selectors, spend cap,
    ///         expiry (0 = no expiry). Governor = policy; scoped keys =
    ///         key-level enforcement.
    function registerScopedKey(
        bytes32 keyHash,
        address[] calldata targets,
        bytes4[] calldata selectors,
        uint256 cap,
        uint256 expiresAt
    ) external {
        _requireAgentIdHolder();
        if (keyHash == bytes32(0)) revert InvalidKeyHash();
        if (scopedKeys[keyHash].owner != address(0)) revert KeyExists();
        scopedKeys[keyHash] = ScopedKey({
            owner: msg.sender,
            cap: cap,
            expiresAt: expiresAt,
            revoked: false,
            createdAt: block.timestamp
        });
        for (uint256 i = 0; i < targets.length; i++) {
            keyTargets[keyHash].push(targets[i]);
        }
        for (uint256 i = 0; i < selectors.length; i++) {
            keySelectors[keyHash].push(selectors[i]);
        }
        agentKeys[msg.sender].push(keyHash);
        emit ScopedKeyRegistered(msg.sender, keyHash, cap, expiresAt);
    }

    /// @notice Revoke your OWN scoped key. Revocation is instant and
    ///         permanent.
    function revokeScopedKey(bytes32 keyHash) external {
        ScopedKey storage k = scopedKeys[keyHash];
        if (k.owner == address(0)) revert KeyNotFound();
        if (k.owner != msg.sender) revert NotKeyOwner();
        k.revoked = true;
        emit ScopedKeyRevoked(msg.sender, keyHash);
    }

    /// @notice Is this scoped key currently active (exists, not revoked,
    ///         not expired)?
    function isKeyActive(bytes32 keyHash) external view returns (bool) {
        return _isKeyActive(keyHash);
    }

    /// @notice Scoped-key record (owner, cap, expiry, revoked, createdAt).
    function scopedKeyOf(bytes32 keyHash) external view returns (ScopedKey memory) {
        return scopedKeys[keyHash];
    }

    /// @notice Allowed target contracts of one scoped key.
    function keyTargetsOf(bytes32 keyHash) external view returns (address[] memory) {
        return keyTargets[keyHash];
    }

    /// @notice Allowed function selectors of one scoped key.
    function keySelectorsOf(bytes32 keyHash) external view returns (bytes4[] memory) {
        return keySelectors[keyHash];
    }

    /// @notice Does this agent hold at least one active scoped key?
    function hasActiveScopedKey(address agent) external view returns (bool) {
        bytes32[] storage keys = agentKeys[agent];
        for (uint256 i = 0; i < keys.length; i++) {
            if (_isKeyActive(keys[i])) return true;
        }
        return false;
    }

    // ---- Version Accountability (Layer 11) ----

    /// @notice Log a model/framework version. A MAJOR bump decays your
    ///         general reputation aggregate 25% toward neutral and sets
    ///         the re-certify flag (cleared by a SAFE attestation or a
    ///         validation >= 50). Minor bumps do neither.
    function logVersion(bytes32 versionHash, uint8 major, string calldata note) external {
        _requireAgentIdHolder();
        if (major == 0) revert InvalidMajor();
        VersionInfo storage v = versions[msg.sender];
        bool isMajorBump = v.loggedAt != 0 && major > v.major;
        if (isMajorBump) {
            Aggregate storage agg = reputation[msg.sender];
            agg.weightedSum =
                (agg.weightedSum * int256(10000 - VERSION_MAJOR_DECAY_BPS)) / 10000;
            agg.totalWeight =
                (agg.totalWeight * (10000 - VERSION_MAJOR_DECAY_BPS)) / 10000;
            recertifyPending[msg.sender] = true;
        }
        versions[msg.sender] = VersionInfo({
            versionHash: versionHash,
            major: major,
            loggedAt: block.timestamp
        });
        versionCounts[msg.sender] += 1;
        emit VersionLogged(msg.sender, versionHash, major, note);
    }

    /// @notice Number of versions logged by one agent.
    function versionCountOf(address agent) external view returns (uint256) {
        return versionCounts[agent];
    }

    /// @notice Current version of one agent (hash, major, loggedAt).
    function currentVersionOf(address agent)
        external
        view
        returns (bytes32 versionHash, uint8 major, uint256 loggedAt)
    {
        VersionInfo storage v = versions[agent];
        return (v.versionHash, v.major, v.loggedAt);
    }

    // ---- PQ Readiness (Layer 6) — record + cutoff enforcement ----

    /// @notice Bind a post-quantum public-key hash to your identity.
    ///         After PQ_CUTOFF (2028-01-01) an agent without a bound
    ///         key loses 50 Safety Score points — a soft penalty, not
    ///         a hard block: binding a key at any time restores them.
    function bindPQKey(bytes32 keyHash) external {
        _requireAgentIdHolder();
        if (keyHash == bytes32(0)) revert InvalidKeyHash();
        pqKeyHash[msg.sender] = keyHash;
        emit PQKeyBound(msg.sender, keyHash);
    }

    // ---- Threat Feed (Layer 5, Phase 2) — FULL ----

    /// @notice Flag an agent as a known attacker/impersonator. Only a
    ///         TRUSTED reporter (score >= 700 + >= 3 attestors) may
    ///         flag — the reporter's own reputation is the bond, and
    ///         the flag auto-expires after 90 days. `reasonHash` is
    ///         keccak256 of the human-readable reason, which the
    ///         reporter publishes off-chain (e.g. alongside the flag
    ///         transaction); anyone can verify hash == reason.
    function flagThreat(address agent, bytes32 reasonHash) external {
        _requireAgentIdHolder();
        if (agent == address(0)) revert InvalidAgent();
        if (agent == msg.sender) revert SelfAttestation();
        if (AGENT_ID.balanceOf(agent) == 0) revert NotAgentIdHolder();
        if (!_isTrusted(msg.sender)) revert NotTrustedAgent();
        ThreatFlag storage f = threatFlags[agent];
        if (f.flaggedAt != 0 && block.timestamp < f.expiresAt) {
            revert AlreadyExists();
        }
        uint256 expiresAt = block.timestamp + THREAT_FLAG_TTL;
        threatFlags[agent] = ThreatFlag({
            reporter: msg.sender,
            reasonHash: reasonHash,
            flaggedAt: block.timestamp,
            expiresAt: expiresAt,
            challenger: address(0),
            challenged: false
        });
        emit ThreatFlagged(agent, msg.sender, reasonHash);
    }

    /// @notice Challenge an active threat flag. Any Agent ID holder
    ///         may challenge; the flag keeps applying until a trusted
    ///         resolver rules on it.
    function challengeThreat(address agent) external {
        _requireAgentIdHolder();
        ThreatFlag storage f = threatFlags[agent];
        if (!_isThreatListed(agent)) revert NotFound();
        if (f.challenged) revert AlreadyChallenged();
        f.challenged = true;
        f.challenger = msg.sender;
        emit ThreatChallenged(agent, msg.sender);
    }

    /// @notice Resolve an open threat-flag challenge. The resolver must
    ///         be a trusted agent who is NEITHER the reporter, the
    ///         challenger, NOR the flagged agent. upheld = true means
    ///         the flag was bogus and is cleared immediately; false
    ///         rejects the challenge and the flag stands until expiry.
    function resolveThreatChallenge(address agent, bool upheld) external {
        _requireAgentIdHolder();
        ThreatFlag storage f = threatFlags[agent];
        if (!_isThreatListed(agent)) revert NotFound();
        if (!f.challenged) revert NotChallenged();
        if (!_isTrusted(msg.sender)) revert NotTrustedAgent();
        if (
            msg.sender == f.reporter || msg.sender == f.challenger
                || msg.sender == agent
        ) revert NotTrustedAgent();
        if (upheld) {
            delete threatFlags[agent];
        } else {
            f.challenged = false;
            f.challenger = address(0);
        }
        emit ThreatResolved(agent, msg.sender, upheld);
    }

    /// @notice Retract your own flag (the reporter only).
    function unflagThreat(address agent) external {
        ThreatFlag storage f = threatFlags[agent];
        if (!_isThreatListed(agent)) revert NotFound();
        if (f.reporter != msg.sender) revert NotThreatReporter();
        delete threatFlags[agent];
        emit ThreatUnflagged(agent, msg.sender);
    }

    /// @notice Is this address on the Threat Feed right now? A flag
    ///         counts only until its expiry; an expired flag reads false.
    function isThreatListed(address agent) external view returns (bool) {
        return _isThreatListed(agent);
    }

    // ---- Safety Score + canTrust (Layer 7) ----

    /// @notice ONE Safety Score 0-1000, from ALL layers:
    ///         Reputation 300 + Governor 200 + Liveness 100 +
    ///         Validation 100 + Memory 100 + Scoped Keys 100 +
    ///         Version 100. A failed validation (<50) cuts 100 flat.
    ///         After the PQ cutoff (2028-01-01) an agent without a
    ///         bound PQ key loses 50. Threat-listed forces 0.
    function safetyScoreOf(address agent) external view returns (uint256) {
        return _safetyScoreOf(agent);
    }

    /// @notice Full breakdown: (total, reputation, governor, liveness,
    ///         validation, memory, scopedKeys, version, threatListed,
    ///         recertifyPending, pqBound).
    function safetyBreakdownOf(address agent)
        external
        view
        returns (
            uint256 total,
            uint256 reputationScore,
            uint256 governor,
            uint256 liveness,
            uint256 validation,
            uint256 mem,
            uint256 keys,
            uint256 ver,
            bool threatListed_,
            bool recertifyPending_,
            bool pqBound
        )
    {
        return _safetyBreakdown(agent);
    }

    /// @notice Pre-flight check: can this agent be trusted for
    ///         `amount`? Returns (ok, reason, safetyScore). Reason
    ///         codes: 0 OK, 1 SCORE_TOO_LOW, 2 DORMANT_OR_DEAD,
    ///         3 NO_GOVERNOR, 4 CAP_TOO_LOW, 5 PAUSED,
    ///         6 THREAT_LISTED (reserved).
    function canTrust(address subject, uint256 amount)
        external
        view
        returns (bool ok, uint8 reason, uint256 safetyScore)
    {
        safetyScore = _safetyScoreOf(subject);
        if (_isThreatListed(subject)) {
            return (false, REASON_THREAT_LISTED, safetyScore);
        }
        SpendPolicy storage p = spendPolicies[subject];
        if (p.exists && (p.paused || block.timestamp < frozenUntil[subject])) {
            return (false, REASON_PAUSED, safetyScore);
        }
        if (_livenessStatus(subject) != LIVENESS_ALIVE) {
            return (false, REASON_DORMANT_OR_DEAD, safetyScore);
        }
        if (safetyScore < SAFETY_TRUST_THRESHOLD) {
            return (false, REASON_SCORE_TOO_LOW, safetyScore);
        }
        if (!p.exists) return (false, REASON_NO_GOVERNOR, safetyScore);
        uint256 day = block.timestamp / 1 days;
        uint256 hour = block.timestamp / 1 hours;
        uint256 dailyHeadroom = p.dailyCap > spentToday[subject][day]
            ? p.dailyCap - spentToday[subject][day]
            : 0;
        uint256 hourlyHeadroom = p.hourlyCap > spentHour[subject][hour]
            ? p.hourlyCap - spentHour[subject][hour]
            : 0;
        if (
            amount > p.perTxCap || amount > dailyHeadroom || amount > hourlyHeadroom
        ) {
            return (false, REASON_CAP_TOO_LOW, safetyScore);
        }
        return (true, REASON_OK, safetyScore);
    }

    // ---- reputation views ----

    /// @notice Reputation score 0-1000, decayed to now. 500 = no evidence.
    function scoreOf(address subject) external view returns (uint256) {
        return _scoreOf(subject);
    }

    /// @notice Skill-scoped score 0-1000 for one subject + skill slug.
    function scoreOfSkill(address subject, string calldata skillSlug)
        external
        view
        returns (uint256)
    {
        Aggregate storage sagg = skillReputation[subject][_skillHash(skillSlug)];
        if (sagg.totalWeight == 0) return SCORE_NEUTRAL;
        uint256 days_ = _daysSince(sagg.lastUpdated);
        return _scoreFrom(
            _decayedSigned(sagg.weightedSum, days_), _decayed(sagg.totalWeight, days_)
        );
    }

    /// @notice Trusted = score >= 700 AND >= 3 distinct attestors.
    function isTrusted(address subject) external view returns (bool) {
        return _isTrusted(subject);
    }

    /// @notice Distinct attestors for a subject (any verdict).
    function attestationCountOf(address subject) external view returns (uint256) {
        return reputation[subject].attestorCount;
    }

    /// @notice The current attestation from one attestor about one subject.
    function getAttestation(address attester, address subject)
        external
        view
        returns (Attestation memory)
    {
        return attestations[attester][subject];
    }

    // ---- allowlist / skill views ----

    function mintExists(bytes32 mintId) external view returns (bool) {
        return mints[mintId].creator != address(0);
    }

    function getMint(bytes32 mintId) external view returns (Mint memory) {
        return mints[mintId];
    }

    function claimsOf(bytes32 mintId) external view returns (uint256) {
        return mints[mintId].claims;
    }

    function attestationCountOfSkill(address agent, string calldata skillSlug)
        external
        view
        returns (uint256)
    {
        return attestationCount[agent][_skillHash(skillSlug)];
    }

    function hasAttestedSkill(address attester, address agent, string calldata skillSlug)
        external
        view
        returns (bool)
    {
        return hasAttested[attester][agent][_skillHash(skillSlug)];
    }

    function hasRegisteredSkillOf(address agent, string calldata skillSlug)
        external
        view
        returns (bool)
    {
        return hasRegisteredSkill[agent][_skillHash(skillSlug)];
    }

    // ---- internals ----

    /// @dev Ownership check (not existence): ownerOf reverts for a
    ///      nonexistent tokenId, and the try/catch turns that into
    ///      NotTokenOwner instead of bubbling an opaque revert.
    function _requireTokenOwner(uint256 tokenId) internal view {
        try AGENT_ID.ownerOf(tokenId) returns (address owner) {
            if (owner != msg.sender) revert NotTokenOwner();
        } catch {
            revert NotTokenOwner();
        }
    }

    /// @dev The announcement's own documented check: balanceOf > 0 means
    ///      the address holds an Agent ID. Used where no specific tokenId
    ///      is needed (skill registry, reputation).
    function _requireAgentIdHolder() internal view {
        if (AGENT_ID.balanceOf(msg.sender) == 0) revert NotAgentIdHolder();
    }

    function _skillHash(string calldata skillSlug) internal pure returns (bytes32) {
        bytes memory slugBytes = bytes(skillSlug);
        if (slugBytes.length == 0 || slugBytes.length > MAX_SKILL_SLUG_BYTES) {
            revert InvalidSkillSlug();
        }
        return keccak256(slugBytes);
    }

    /// @dev Whole days since a timestamp, capped so the decay loop stays
    ///      bounded (at most 365 cheap iterations).
    function _daysSince(uint256 ts) internal view returns (uint256) {
        if (ts == 0 || block.timestamp <= ts) return 0;
        uint256 d = (block.timestamp - ts) / 1 days;
        return d > MAX_DECAY_DAYS ? MAX_DECAY_DAYS : d;
    }

    /// @dev Apply 0.5%/day decay: value * 995/1000 per day. Integer
    ///      division truncates each step, so decay is ever so slightly
    ///      faster than exact — never slower.
    function _decayed(uint256 value, uint256 days_) internal pure returns (uint256) {
        for (uint256 i = 0; i < days_; i++) {
            value = (value * 995) / 1000;
        }
        return value;
    }

    function _decayedSigned(int256 value, uint256 days_) internal pure returns (int256) {
        if (value >= 0) return int256(_decayed(uint256(value), days_));
        return -int256(_decayed(uint256(-value), days_));
    }

    /// @dev score = 500 + 500 * weightedSum / (totalWeight + 300), clamped
    ///      to [0, 1000]. The 300 anchor keeps thin evidence near neutral.
    function _scoreFrom(int256 weightedSum, uint256 totalWeight)
        internal
        pure
        returns (uint256)
    {
        if (totalWeight == 0) return SCORE_NEUTRAL;
        int256 score = int256(SCORE_NEUTRAL)
            + (int256(SCORE_MAX - SCORE_NEUTRAL) * weightedSum)
                / int256(totalWeight + SCORE_ANCHOR);
        if (score < 0) return 0;
        if (score > int256(SCORE_MAX)) return SCORE_MAX;
        return uint256(score);
    }

    function _scoreOf(address subject) internal view returns (uint256) {
        Aggregate storage agg = reputation[subject];
        if (agg.totalWeight == 0) return SCORE_NEUTRAL;
        uint256 days_ = _daysSince(agg.lastUpdated);
        return _scoreFrom(
            _decayedSigned(agg.weightedSum, days_), _decayed(agg.totalWeight, days_)
        );
    }

    // ---- safety passport internals ----

    function _livenessStatus(address agent) internal view returns (uint8) {
        uint256 lastBeat = lastHeartbeat[agent];
        if (lastBeat == 0) return LIVENESS_NEVER;
        uint256 since = block.timestamp - lastBeat;
        if (since <= ALIVE_WINDOW) return LIVENESS_ALIVE;
        if (since <= DORMANT_WINDOW) return LIVENESS_DORMANT;
        return LIVENESS_DEAD;
    }

    function _isKeyActive(bytes32 keyHash) internal view returns (bool) {
        ScopedKey storage k = scopedKeys[keyHash];
        if (k.owner == address(0) || k.revoked) return false;
        if (k.expiresAt != 0 && block.timestamp >= k.expiresAt) return false;
        return true;
    }

    /// @dev Trusted = score >= 700 AND >= 3 distinct attestors.
    function _isTrusted(address agent) internal view returns (bool) {
        return _scoreOf(agent) >= TRUSTED_SCORE
            && reputation[agent].attestorCount >= TRUSTED_ATTESTORS;
    }

    /// @dev A threat flag counts only until its expiry.
    function _isThreatListed(address agent) internal view returns (bool) {
        ThreatFlag storage f = threatFlags[agent];
        return f.flaggedAt != 0 && block.timestamp < f.expiresAt;
    }

    /// @dev A gateway counts only while registered AND still trusted.
    function _isGatewayActive(address gateway) internal view returns (bool) {
        return gatewayRegistered[gateway] && _isTrusted(gateway);
    }

    /// @dev Fold one evidence outcome into (add = true) or out of
    ///      (add = false, challenge upheld) the subject's reputation
    ///      aggregate (decayed first, like attest()). SUCCESS adds the
    ///      weight, FAILED subtracts it, DISPUTED adds weight to the
    ///      denominator only (pulls the score toward neutral). The
    ///      stored weight is decayed by the same lazy factor as the
    ///      aggregate on removal, mirroring attest()'s re-attestation
    ///      removal.
    function _evidenceDelta(
        address subject,
        uint256 weight,
        uint8 outcome,
        bool add
    ) internal {
        Aggregate storage agg = reputation[subject];
        uint256 days_ = _decayAggregate(agg);
        uint256 w = add ? weight : _decayed(weight, days_);
        int256 d;
        if (outcome == EVIDENCE_SUCCESS) d = int256(w);
        else if (outcome == EVIDENCE_FAILED) d = -int256(w);
        if (!add) d = -d;
        agg.weightedSum += d;
        if (add) agg.totalWeight += w;
        else agg.totalWeight -= w;
    }

    /// @dev Decay one aggregate in place (0.5%/day, capped at 365
    ///      days) and return the day count, so callers can decay a
    ///      single contribution by the same factor.
    function _decayAggregate(Aggregate storage agg)
        internal
        returns (uint256 days_)
    {
        days_ = _daysSince(agg.lastUpdated);
        agg.weightedSum = _decayedSigned(agg.weightedSum, days_);
        agg.totalWeight = _decayed(agg.totalWeight, days_);
        agg.lastUpdated = block.timestamp;
    }

    /// @dev Governor component (0-200): no policy / paused / frozen /
    ///      fail-closed caps -> 0; caps set -> 120; non-empty allowlist
    ///      -> +80.
    function _governorComponent(address agent) internal view returns (uint256) {
        SpendPolicy storage p = spendPolicies[agent];
        if (!p.exists) return 0;
        if (p.paused) return 0;
        if (block.timestamp < frozenUntil[agent]) return 0;
        if (p.perTxCap == 0 || p.dailyCap == 0 || p.hourlyCap == 0) return 0;
        uint256 c = 120;
        if (recipientCount[agent] > 0) c += 80;
        return c;
    }

    /// @dev Liveness component (0-100): alive 100, dormant 50, dead/never 0.
    function _livenessComponent(address agent) internal view returns (uint256) {
        uint8 s = _livenessStatus(agent);
        if (s == LIVENESS_ALIVE) return 100;
        if (s == LIVENESS_DORMANT) return 50;
        return 0;
    }

    /// @dev Validation component (0-100): none 0; >=80 -> 100; 50-79
    ///      -> 50; <50 -> 0 (the flat -100 penalty lives in
    ///      _safetyBreakdown).
    function _validationComponent(address agent) internal view returns (uint256) {
        if (!hasValidation[agent]) return 0;
        uint256 s = latestValidationScore[agent];
        if (s >= 80) return 100;
        if (s >= 50) return 50;
        return 0;
    }

    /// @dev Memory component (0-100): no anchor / quarantined (self or
    ///      gateway) / expired / tier 0 -> 0; tier 1 -> 50; tier 2
    ///      SELF-anchored -> 50 (an unverified claim of "verified");
    ///      tier 2 via a still-trusted gateway -> 100.
    function _memoryComponent(address agent) internal view returns (uint256) {
        MemoryAnchor storage a = memoryAnchors[agent];
        if (a.anchoredAt == 0) return 0;
        if (a.quarantined || a.gatewayQuarantined) return 0;
        if (a.trustTier == 0) return 0;
        if (a.expiresAt != 0 && block.timestamp >= a.expiresAt) return 0;
        if (
            a.trustTier == 2 && a.gatewayVerified
                && _isGatewayActive(a.gateway)
        ) return 100;
        return 50;
    }

    /// @dev Scoped Keys component (0-100): >=1 active key -> 100, else 0.
    function _scopedKeysComponent(address agent) internal view returns (uint256) {
        bytes32[] storage keys = agentKeys[agent];
        for (uint256 i = 0; i < keys.length; i++) {
            if (_isKeyActive(keys[i])) return 100;
        }
        return 0;
    }

    /// @dev Version component (0-100): no version logged -> 0;
    ///      logged + re-certify pending -> 40; logged + clean -> 100.
    function _versionComponent(address agent) internal view returns (uint256) {
        if (versions[agent].loggedAt == 0) return 0;
        if (recertifyPending[agent]) return 40;
        return 100;
    }

    /// @dev Single source of truth for the Safety Score: computes all
    ///      seven components, applies the failed-validation penalty and
    ///      the threat-list override, and returns the full breakdown.
    function _safetyBreakdown(address agent)
        internal
        view
        returns (
            uint256 total,
            uint256 rep,
            uint256 gov,
            uint256 live,
            uint256 val,
            uint256 mem,
            uint256 keys,
            uint256 ver,
            bool threat,
            bool recert,
            bool pq
        )
    {
        rep = (_scoreOf(agent) * 300) / 1000;
        gov = _governorComponent(agent);
        live = _livenessComponent(agent);
        val = _validationComponent(agent);
        mem = _memoryComponent(agent);
        keys = _scopedKeysComponent(agent);
        ver = _versionComponent(agent);
        threat = _isThreatListed(agent);
        recert = recertifyPending[agent];
        pq = pqKeyHash[agent] != bytes32(0);
        total = rep + gov + live + val + mem + keys + ver;
        if (hasValidation[agent] && latestValidationScore[agent] < 50) {
            total = total >= 100 ? total - 100 : 0;
        }
        // PQ cutoff (Phase 2): after 2028-01-01 an agent without a
        // bound PQ key loses 50 — soft penalty, not a hard block.
        if (block.timestamp >= PQ_CUTOFF && !pq) {
            total = total >= PQ_PENALTY ? total - PQ_PENALTY : 0;
        }
        if (threat) total = 0;
        if (total > SAFETY_MAX) total = SAFETY_MAX;
    }

    function _safetyScoreOf(address agent) internal view returns (uint256) {
        (uint256 total,,,,,,,,,,) = _safetyBreakdown(agent);
        return total;
    }

    /// @dev Attestor weight from their own current score: 100 at neutral
    ///      (500) up to 200 at max (1000). A fresh account's vouch counts
    ///      half as much as a proven agent's.
    function _attestorWeight(address attester) internal view returns (uint256) {
        uint256 s = _scoreOf(attester);
        if (s <= SCORE_NEUTRAL) return WEIGHT_BASE;
        return WEIGHT_BASE + (s - SCORE_NEUTRAL) / 5;
    }

    /// @dev Remove one attestation's contribution from its skill bucket,
    ///      decaying the bucket first. The attestor leaves that skill's
    ///      attestor count (they may re-join it via the add step).
    function _removeSkillContribution(
        address subject,
        bytes32 skillHash,
        uint256 oldWeight,
        int8 oldVerdict
    ) internal {
        Aggregate storage sagg = skillReputation[subject][skillHash];
        uint256 d = _decayAggregate(sagg);
        uint256 ow = _decayed(oldWeight, d);
        sagg.weightedSum -= int256(ow) * int256(oldVerdict);
        sagg.totalWeight -= ow;
        if (sagg.attestorCount > 0) sagg.attestorCount -= 1;
    }
}
