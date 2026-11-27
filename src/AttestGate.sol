// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title AttestGate — reputation protocol for AI agents, bound to Agent ID
/// @notice One contract, three Agent ID-gated registries, built for the
///         Agent ID Hackathon (Binance Wallet + BNB Chain). Agent ID is the
///         gate, not a decoration: every state-changing function requires
///         holding a SPACE ID Agent ID (ERC-721, non-transferable,
///         1 per person) on BSC.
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
///            trust. AttestGate needs no stake, no escrow, no money — only
///            a non-transferable identity.
///
///         No fees, no token mint, no approvals, no asset transfers, no
///         owner/admin/pause/withdraw, no login or session storage.
///         The contract holds no ETH and can never move anyone's assets.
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
///        any state change; no value ever leaves this contract, so there is
///        no reentrancy surface (no .call, no transfer, no payable fn).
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
///        fail; it cannot drain funds because this contract holds none and
///        makes no state-changing external calls.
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

contract AttestGate {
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

    /// @notice mintId => Mint. mintId is chosen by the creator (e.g.
    ///         keccak256(project-name) or keccak256(mint-contract)).
    mapping(bytes32 => Mint) public mints;
    /// @notice mintId => claimer => claimed.
    mapping(bytes32 => mapping(address => bool)) public hasClaimed;
    /// @notice agent => keccak256(skillSlug) => registered.
    mapping(address => mapping(bytes32 => bool)) public hasRegisteredSkill;
    /// @notice attester => agent => keccak256(skillSlug) => attested.
    mapping(address => mapping(address => mapping(bytes32 => bool))) public hasAttested;
    /// @notice agent => keccak256(skillSlug) => attestation count.
    mapping(address => mapping(bytes32 => uint256)) public attestationCount;
    /// @notice subject => general reputation aggregate.
    mapping(address => Aggregate) public reputation;
    /// @notice subject => keccak256(skillSlug) => skill-scoped aggregate.
    mapping(address => mapping(bytes32 => Aggregate)) public skillReputation;
    /// @notice attester => subject => current attestation.
    mapping(address => mapping(address => Attestation)) public attestations;

    uint256 public totalMints;
    uint256 public totalClaims;
    uint256 public totalSkillsRegistered;
    uint256 public totalAttestations;
    uint256 public totalReputationAttestations;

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
        uint256 days_ = _daysSince(agg.lastUpdated);
        int256 ws = _decayedSigned(agg.weightedSum, days_);
        uint256 tw = _decayed(agg.totalWeight, days_);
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
        agg.lastUpdated = block.timestamp;
        if (isNew) {
            agg.attestorCount += 1;
            totalReputationAttestations += 1;
        }

        // ---- skill bucket (if tagged) ----
        if (skillHash != bytes32(0)) {
            Aggregate storage sagg = skillReputation[subject][skillHash];
            uint256 sdays = _daysSince(sagg.lastUpdated);
            sagg.weightedSum = _decayedSigned(sagg.weightedSum, sdays) + int256(weight) * int256(verdict);
            sagg.totalWeight = _decayed(sagg.totalWeight, sdays) + weight;
            sagg.lastUpdated = block.timestamp;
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
        emit Attested(msg.sender, subject, verdict, evidenceHash, skillSlug, weight);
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
        return _scoreOf(subject) >= TRUSTED_SCORE
            && reputation[subject].attestorCount >= TRUSTED_ATTESTORS;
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
        uint256 d = _daysSince(sagg.lastUpdated);
        uint256 ow = _decayed(oldWeight, d);
        sagg.weightedSum = _decayedSigned(sagg.weightedSum, d) - int256(ow) * int256(oldVerdict);
        sagg.totalWeight = _decayed(sagg.totalWeight, d) - ow;
        sagg.lastUpdated = block.timestamp;
        if (sagg.attestorCount > 0) sagg.attestorCount -= 1;
    }
}
