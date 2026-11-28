// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/TransKuroGate.sol";

/// @notice Minimal ERC-721 stand-in for the SPACE ID Agent ID contract
///         (same pattern as the other test files; test files cannot
///         share it).
contract MockAgentIdPhase2 {
    mapping(uint256 => address) private _owners;
    mapping(address => uint256) private _balances;

    function mint(address to, uint256 tokenId) external {
        require(_owners[tokenId] == address(0), "taken");
        _owners[tokenId] = to;
        _balances[to] += 1;
    }

    function ownerOf(uint256 tokenId) external view returns (address) {
        address owner = _owners[tokenId];
        require(owner != address(0), "nonexistent");
        return owner;
    }

    function balanceOf(address owner) external view returns (uint256) {
        return _balances[owner];
    }
}

/// @notice Tests for the TransKuroGate Phase 2 layers:
///         L4 Evidence Ledger (full, score-integrated), L5 Threat Feed
///         (full, trusted-only writer + challenge), L6 PQ cutoff
///         enforcement, L9 Memory gateway registry + quarantine.
///         The 49 v1 tests + 79 Passport tests must stay green
///         alongside these.
contract TransKuroGatePhase2Test is Test {
    TransKuroGate gate;
    MockAgentIdPhase2 agentId;

    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    address carol = address(0xCA901);
    address eve = address(0xE9E);
    address frank = address(0xF0A0);
    address dave = address(0xDA9E); // holds no Agent ID

    bytes32 constant TASK_1 = bytes32(uint256(1));
    bytes32 constant TASK_2 = bytes32(uint256(2));
    bytes32 constant TASK_3 = bytes32(uint256(3));
    bytes32 constant TASK_4 = bytes32(uint256(4));
    bytes32 constant EV_HASH = keccak256("evidence-1");
    bytes32 constant MEM_ROOT = keccak256("memory-root-1");
    bytes32 constant KEY_HASH = keccak256("session-key-1");
    bytes32 constant VER_V1 = keccak256("model-v1.0");
    bytes32 constant ENDPOINT = keccak256("https://alice.agent.example");
    bytes32 constant REQ_HASH = keccak256("validation-request-1");
    bytes32 constant PQ_KEY = keccak256("ml-dsa-65-key-1");
    bytes32 constant REASON_SCAM = keccak256("scam: drains user funds");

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
        address indexed agent, address indexed resolver, bool upheld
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

    function setUp() public {
        agentId = new MockAgentIdPhase2();
        gate = new TransKuroGate(address(agentId));
        agentId.mint(alice, 1);
        agentId.mint(bob, 2);
        agentId.mint(carol, 3);
        agentId.mint(eve, 4);
        agentId.mint(frank, 5);
        // dave gets nothing
        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
        vm.deal(carol, 100 ether);
        vm.deal(eve, 100 ether);
        vm.deal(frank, 100 ether);
        vm.deal(dave, 100 ether);
    }

    // ---- helpers ----

    /// @dev Frank trusted: 3 SAFE attestations from fresh holders
    ///      (weights 100 each -> score 750, 3 attestors).
    function _trustFrank() internal {
        vm.prank(bob);
        gate.attest(frank, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(frank, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(frank, 1, bytes32(0), "");
        assertTrue(gate.isTrusted(frank));
    }

    /// @dev Alice's reputation to 750: 3 SAFE attestations (weight 100).
    function _aliceRep750() internal {
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(alice, 1, bytes32(0), "");
        assertEq(gate.scoreOf(alice), 750);
    }

    /// @dev Alice at 725 with NO governor: rep 225 + live 100 + val 100
    ///      + gateway memory 100 + keys 100 + version 100.
    function _alice725NoGovernor() internal {
        _aliceRep750();
        vm.prank(alice);
        gate.heartbeat(ENDPOINT);
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(carol);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );
        _trustFrank();
        vm.prank(frank);
        gate.registerMemoryGateway();
        vm.prank(frank);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
        address[] memory targets = new address[](1);
        targets[0] = address(0xBEEF);
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = bytes4(0x12345678);
        vm.prank(alice);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);
        vm.prank(alice);
        gate.logVersion(VER_V1, 1, "v1");
        assertEq(gate.safetyScoreOf(alice), 725);
    }

    function _evidenceId(address subject, bytes32 taskId, address anchorer)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(subject, taskId, anchorer));
    }

    // ---- L4 Evidence Ledger ----

    function test_evidenceAnchorSuccess() public {
        vm.prank(alice);
        vm.expectEmit(true, true, true, true);
        emit EvidenceAnchored(bob, alice, TASK_1, EV_HASH, 1, 100);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        // Fresh attestor weight 100: 500 + 500*100/400 = 625.
        assertEq(gate.scoreOf(bob), 625);
        assertEq(gate.validEvidenceCount(bob), 1);
        assertEq(gate.activeEvidenceCount(alice, bob), 1);
    }

    function test_evidenceAnchorFailed() public {
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 0);
        // FAILED subtracts the weight: 500 - 125 = 375.
        assertEq(gate.scoreOf(bob), 375);
        assertEq(gate.validEvidenceCount(bob), 1);
    }

    function test_evidenceAnchorDisputed() public {
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 2);
        // DISPUTED adds weight to the denominator only: score stays 500.
        assertEq(gate.scoreOf(bob), 500);
        assertEq(gate.validEvidenceCount(bob), 1);
    }

    function test_evidenceAnchorRevertsSelf() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.SelfAttestation.selector);
        gate.anchorEvidence(alice, TASK_1, EV_HASH, 1);
    }

    function test_evidenceAnchorRevertsNonHolderSubject() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.anchorEvidence(dave, TASK_1, EV_HASH, 1);
    }

    function test_evidenceAnchorRevertsNonHolderAnchorer() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
    }

    function test_evidenceAnchorRevertsInvalidOutcome() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidEvidence.selector);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 3);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidEvidence.selector);
        gate.anchorEvidence(bob, bytes32(0), EV_HASH, 1);
    }

    function test_evidenceAnchorRevertsDuplicate() public {
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.AlreadyExists.selector);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        // Same taskId, different anchorer = a different record: allowed.
        vm.prank(carol);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        assertEq(gate.validEvidenceCount(bob), 2);
    }

    function test_evidencePairCap() public {
        _trustFrank();
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_2, EV_HASH, 1);
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_3, EV_HASH, 1);
        assertEq(gate.activeEvidenceCount(alice, bob), 3);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.EvidencePairCapReached.selector);
        gate.anchorEvidence(bob, TASK_4, EV_HASH, 1);
        // Resolve one invalid -> the slot frees up.
        bytes32 id1 = _evidenceId(bob, TASK_1, alice);
        vm.prank(eve);
        gate.challengeEvidence(id1);
        vm.prank(frank);
        gate.resolveEvidenceChallenge(id1, true);
        assertEq(gate.activeEvidenceCount(alice, bob), 2);
        assertEq(gate.validEvidenceCount(bob), 2);
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_4, EV_HASH, 1);
        assertEq(gate.validEvidenceCount(bob), 3);
    }

    function test_evidenceChallengeResolveInvalid() public {
        _trustFrank();
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        assertEq(gate.scoreOf(bob), 625);
        bytes32 id1 = _evidenceId(bob, TASK_1, alice);
        vm.prank(eve);
        vm.expectEmit(true, true, true, true);
        emit EvidenceChallenged(id1, eve, bob);
        gate.challengeEvidence(id1);
        // The record still counts until the resolver rules.
        assertEq(gate.scoreOf(bob), 625);
        vm.prank(frank);
        vm.expectEmit(true, true, false, true);
        emit EvidenceResolved(id1, frank, true);
        gate.resolveEvidenceChallenge(id1, true);
        assertEq(gate.scoreOf(bob), 500);
        assertEq(gate.validEvidenceCount(bob), 0);
        TransKuroGate.Evidence memory ev = gate.evidenceOf(id1);
        assertTrue(ev.invalid);
        assertFalse(ev.challenged);
    }

    function test_evidenceChallengeResolveValid() public {
        _trustFrank();
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        bytes32 id1 = _evidenceId(bob, TASK_1, alice);
        vm.prank(eve);
        gate.challengeEvidence(id1);
        vm.prank(frank);
        gate.resolveEvidenceChallenge(id1, false);
        assertEq(gate.scoreOf(bob), 625);
        assertEq(gate.validEvidenceCount(bob), 1);
        TransKuroGate.Evidence memory ev = gate.evidenceOf(id1);
        assertFalse(ev.invalid);
        assertFalse(ev.challenged);
        assertEq(ev.challenger, address(0));
    }

    function test_evidenceResolveExclusions() public {
        _trustFrank();
        // bob trusted (subject exclusion must be tested as trusted).
        vm.prank(alice);
        gate.attest(bob, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(bob, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(bob, 1, bytes32(0), "");
        assertTrue(gate.isTrusted(bob));
        // eve trusted (challenger exclusion must be tested as trusted).
        vm.prank(alice);
        gate.attest(eve, 1, bytes32(0), "");
        vm.prank(bob);
        gate.attest(eve, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(eve, 1, bytes32(0), "");
        assertTrue(gate.isTrusted(eve));
        // frank (trusted) anchors SUCCESS about bob.
        vm.prank(frank);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        bytes32 id1 = _evidenceId(bob, TASK_1, frank);
        vm.prank(eve);
        gate.challengeEvidence(id1);
        // anchorer cannot resolve his own evidence
        vm.prank(frank);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.resolveEvidenceChallenge(id1, true);
        // subject cannot resolve evidence about himself
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.resolveEvidenceChallenge(id1, true);
        // challenger cannot resolve her own challenge
        vm.prank(eve);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.resolveEvidenceChallenge(id1, true);
        // untrusted holder cannot resolve
        vm.prank(carol);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.resolveEvidenceChallenge(id1, true);
        // non-holder cannot even reach the resolver check
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.resolveEvidenceChallenge(id1, true);
        // a trusted NEUTRAL resolver can: alice (trusted via bob/carol/eve).
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(alice, 1, bytes32(0), "");
        assertTrue(gate.isTrusted(alice));
        vm.prank(alice);
        gate.resolveEvidenceChallenge(id1, false);
        assertFalse(gate.evidenceOf(id1).challenged);
    }

    function test_evidenceOfView() public {
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        bytes32 id1 = _evidenceId(bob, TASK_1, alice);
        TransKuroGate.Evidence memory ev = gate.evidenceOf(id1);
        assertEq(ev.subject, bob);
        assertEq(ev.anchorer, alice);
        assertEq(ev.taskId, TASK_1);
        assertEq(ev.evidenceHash, EV_HASH);
        assertEq(ev.outcome, 1);
        assertEq(ev.weight, 100);
        assertEq(ev.challenger, address(0));
        assertFalse(ev.challenged);
        assertFalse(ev.invalid);
    }

    function testFuzz_evidenceScoreBounded(uint8 outcomeRaw) public {
        uint8 outcome = uint8(bound(outcomeRaw, 0, 2));
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, outcome);
        uint256 score = gate.scoreOf(bob);
        assertGe(score, 0);
        assertLe(score, 1000);
        assertEq(gate.validEvidenceCount(bob), 1);
    }

    // ---- L5 Threat Feed ----

    function test_threatFlagSuccess() public {
        _trustFrank();
        vm.prank(frank);
        vm.expectEmit(true, true, false, true);
        emit ThreatFlagged(eve, frank, REASON_SCAM);
        gate.flagThreat(eve, REASON_SCAM);
        assertTrue(gate.isThreatListed(eve));
        // Threat zeroes the reputation component: fresh 150 -> 0.
        assertEq(gate.safetyScoreOf(eve), 0);
        (bool ok, uint8 reason, uint256 score) = gate.canTrust(eve, 0);
        assertFalse(ok);
        assertEq(reason, gate.REASON_THREAT_LISTED());
        assertEq(score, 0);
    }

    function test_threatFlagRevertsNonTrusted() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.flagThreat(eve, REASON_SCAM);
    }

    function test_threatFlagRevertsNonAgentId() public {
        _trustFrank();
        vm.prank(frank);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.flagThreat(dave, REASON_SCAM);
    }

    function test_threatFlagRevertsDouble() public {
        _trustFrank();
        vm.prank(frank);
        gate.flagThreat(eve, REASON_SCAM);
        vm.prank(frank);
        vm.expectRevert(TransKuroGate.AlreadyExists.selector);
        gate.flagThreat(eve, REASON_SCAM);
    }

    function test_threatChallengeResolveUpheld() public {
        _trustFrank();
        // alice trusted as the neutral resolver.
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(frank);
        gate.flagThreat(eve, REASON_SCAM);
        vm.prank(carol);
        vm.expectEmit(true, true, false, true);
        emit ThreatChallenged(eve, carol);
        gate.challengeThreat(eve);
        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit ThreatResolved(eve, alice, true);
        gate.resolveThreatChallenge(eve, true);
        assertFalse(gate.isThreatListed(eve));
        assertEq(gate.safetyScoreOf(eve), 150);
    }

    function test_threatChallengeResolveNotUpheld() public {
        _trustFrank();
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(frank);
        gate.flagThreat(eve, REASON_SCAM);
        vm.prank(carol);
        gate.challengeThreat(eve);
        vm.prank(alice);
        gate.resolveThreatChallenge(eve, false);
        // Flag stands, challenge cleared.
        assertTrue(gate.isThreatListed(eve));
        assertEq(gate.safetyScoreOf(eve), 0);
        // A second challenge is possible after the first is rejected.
        vm.prank(bob);
        gate.challengeThreat(eve);
        assertTrue(gate.isThreatListed(eve));
    }

    function test_threatUnflag() public {
        _trustFrank();
        vm.prank(frank);
        gate.flagThreat(eve, REASON_SCAM);
        // Only the reporter may retract.
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NotThreatReporter.selector);
        gate.unflagThreat(eve);
        vm.prank(frank);
        vm.expectEmit(true, true, false, true);
        emit ThreatUnflagged(eve, frank);
        gate.unflagThreat(eve);
        assertFalse(gate.isThreatListed(eve));
        assertEq(gate.safetyScoreOf(eve), 150);
    }

    function test_threatExpiry() public {
        _trustFrank();
        vm.prank(frank);
        gate.flagThreat(eve, REASON_SCAM);
        assertTrue(gate.isThreatListed(eve));
        vm.warp(block.timestamp + 91 days);
        assertFalse(gate.isThreatListed(eve));
        assertEq(gate.safetyScoreOf(eve), 150);
    }

    function test_threatCanTrustReason() public {
        _alice725NoGovernor(); // already makes frank a trusted gateway
        vm.prank(frank);
        gate.flagThreat(alice, REASON_SCAM);
        // A threat listing zeroes the WHOLE Safety Score (not just
        // the reputation component) and canTrust reports THREAT_LISTED.
        assertEq(gate.safetyScoreOf(alice), 0);
        (bool ok, uint8 reason, uint256 score) = gate.canTrust(alice, 0.1 ether);
        assertFalse(ok);
        assertEq(reason, gate.REASON_THREAT_LISTED());
        assertEq(score, 0);
    }

    function test_threatResolveExclusions() public {
        _trustFrank();
        // alice trusted (neutral resolver).
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(alice, 1, bytes32(0), "");
        assertTrue(gate.isTrusted(alice));
        // eve trusted (subject exclusion must be tested as trusted).
        vm.prank(alice);
        gate.attest(eve, 1, bytes32(0), "");
        vm.prank(bob);
        gate.attest(eve, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(eve, 1, bytes32(0), "");
        assertTrue(gate.isTrusted(eve));
        // carol trusted (challenger exclusion must be tested as trusted).
        vm.prank(alice);
        gate.attest(carol, 1, bytes32(0), "");
        vm.prank(bob);
        gate.attest(carol, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(carol, 1, bytes32(0), "");
        assertTrue(gate.isTrusted(carol));
        vm.prank(frank);
        gate.flagThreat(eve, REASON_SCAM);
        vm.prank(carol);
        gate.challengeThreat(eve);
        // reporter cannot resolve his own flag
        vm.prank(frank);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.resolveThreatChallenge(eve, true);
        // subject cannot resolve the flag about herself
        vm.prank(eve);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.resolveThreatChallenge(eve, true);
        // challenger cannot resolve her own challenge
        vm.prank(carol);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.resolveThreatChallenge(eve, true);
        // untrusted holder cannot resolve
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.resolveThreatChallenge(eve, true);
        // trusted neutral resolver can
        vm.prank(alice);
        gate.resolveThreatChallenge(eve, true);
        assertFalse(gate.isThreatListed(eve));
    }

    // ---- L6 PQ cutoff enforcement ----

    function test_pqNoPenaltyBeforeCutoff() public view {
        assertEq(gate.PQ_CUTOFF(), 1830211200); // 2028-01-01 UTC
        assertEq(gate.PQ_PENALTY(), 50);
        assertEq(gate.safetyScoreOf(alice), 150);
    }

    function test_pqPenaltyAfterCutoff() public {
        vm.warp(gate.PQ_CUTOFF());
        assertEq(gate.safetyScoreOf(alice), 100); // 150 - 50
    }

    function test_pqNoPenaltyWithKeyAfterCutoff() public {
        vm.prank(alice);
        gate.bindPQKey(PQ_KEY);
        vm.warp(gate.PQ_CUTOFF());
        assertEq(gate.safetyScoreOf(alice), 150);
    }

    function test_pqBindAfterCutoffRestores() public {
        vm.warp(gate.PQ_CUTOFF());
        assertEq(gate.safetyScoreOf(alice), 100);
        vm.prank(alice);
        gate.bindPQKey(PQ_KEY);
        assertEq(gate.safetyScoreOf(alice), 150);
    }

    // ---- L9 Memory gateway ----

    function test_gatewayRegisterSuccess() public {
        _trustFrank();
        vm.prank(frank);
        vm.expectEmit(true, false, false, true);
        emit MemoryGatewayRegistered(frank);
        gate.registerMemoryGateway();
        assertTrue(gate.gatewayRegistered(frank));
    }

    function test_gatewayRegisterRevertsNonTrusted() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NotTrustedAgent.selector);
        gate.registerMemoryGateway();
    }

    function test_gatewayUnregister() public {
        _trustFrank();
        vm.prank(frank);
        gate.registerMemoryGateway();
        vm.prank(frank);
        vm.expectEmit(true, false, false, true);
        emit MemoryGatewayUnregistered(frank);
        gate.unregisterMemoryGateway();
        assertFalse(gate.gatewayRegistered(frank));
    }

    function test_gatewayAnchorTier2() public {
        _trustFrank();
        vm.prank(frank);
        gate.registerMemoryGateway();
        vm.prank(frank);
        vm.expectEmit(true, true, false, true);
        emit MemoryAnchoredByGateway(alice, frank, MEM_ROOT, 2, 0);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
        (address gw, bool verified, bool gwq, bool active) =
            gate.memoryGatewayOf(alice);
        assertEq(gw, frank);
        assertTrue(verified);
        assertFalse(gwq);
        assertTrue(active);
        assertEq(gate.safetyScoreOf(alice), 250); // 150 + 100
    }

    function test_gatewayAnchorTier1() public {
        _trustFrank();
        vm.prank(frank);
        gate.registerMemoryGateway();
        vm.prank(frank);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 1, 0);
        assertEq(gate.safetyScoreOf(alice), 200); // 150 + 50
    }

    function test_gatewayAnchorRevertsNonGateway() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NotAuthorized.selector);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
    }

    function test_gatewayAnchorRevertsAfterUnregister() public {
        _trustFrank();
        vm.prank(frank);
        gate.registerMemoryGateway();
        vm.prank(frank);
        gate.unregisterMemoryGateway();
        vm.prank(frank);
        vm.expectRevert(TransKuroGate.NotAuthorized.selector);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
    }

    function test_gatewayTrustLoss() public {
        _trustFrank();
        vm.prank(frank);
        gate.registerMemoryGateway();
        vm.prank(frank);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
        assertEq(gate.safetyScoreOf(alice), 250);
        // 200 days idle: frank's reputation decays below 700, so he
        // is no longer an ACTIVE gateway (NotAuthorized covers both
        // unregistered and trust-lost gateways).
        vm.warp(block.timestamp + 200 days);
        assertFalse(gate.isTrusted(frank));
        vm.prank(frank);
        vm.expectRevert(TransKuroGate.NotAuthorized.selector);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
        // The existing anchor is checked LIVE: gateway no longer
        // trusted -> it counts as self-anchored tier-2 (50 pts).
        assertEq(gate.safetyScoreOf(alice), 200);
        (,,, bool active) = gate.memoryGatewayOf(alice);
        assertFalse(active);
    }

    function test_gatewayQuarantine() public {
        _trustFrank();
        vm.prank(frank);
        gate.registerMemoryGateway();
        vm.prank(frank);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
        assertEq(gate.safetyScoreOf(alice), 250);
        vm.prank(frank);
        vm.expectEmit(true, true, false, true);
        emit MemoryGatewayQuarantined(alice, frank, true);
        gate.quarantineMemoryByGateway(alice, true);
        assertEq(gate.safetyScoreOf(alice), 150);
        // The SUBJECT cannot clear a gateway quarantine.
        vm.prank(alice);
        gate.setMemoryQuarantined(false);
        assertEq(gate.safetyScoreOf(alice), 150);
        // Only the writing gateway can lift it.
        vm.prank(frank);
        gate.quarantineMemoryByGateway(alice, false);
        assertEq(gate.safetyScoreOf(alice), 250);
    }

    function test_gatewayQuarantineRevertsNonWriter() public {
        _trustFrank();
        // eve as a SECOND trusted gateway.
        vm.prank(alice);
        gate.attest(eve, 1, bytes32(0), "");
        vm.prank(bob);
        gate.attest(eve, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(eve, 1, bytes32(0), "");
        assertTrue(gate.isTrusted(eve));
        vm.prank(eve);
        gate.registerMemoryGateway();
        vm.prank(frank);
        gate.registerMemoryGateway();
        vm.prank(frank);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
        // Another gateway may not touch an anchor it did not write.
        vm.prank(eve);
        vm.expectRevert(TransKuroGate.NotAuthorized.selector);
        gate.quarantineMemoryByGateway(alice, true);
        // The subject may not quarantine via the gateway path either.
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.NotAuthorized.selector);
        gate.quarantineMemoryByGateway(alice, true);
        // The writing gateway can.
        vm.prank(frank);
        gate.quarantineMemoryByGateway(alice, true);
        assertEq(gate.safetyScoreOf(alice), 150);
    }

    // ---- gas measurements (Phase 2 functions) ----

    function test_phase2Gas() public {
        _trustFrank();
        uint256 before;
        before = gasleft();
        vm.prank(alice);
        gate.anchorEvidence(bob, TASK_1, EV_HASH, 1);
        emit log_named_uint("anchorEvidence gas", before - gasleft());

        bytes32 id1 = _evidenceId(bob, TASK_1, alice);
        before = gasleft();
        vm.prank(eve);
        gate.challengeEvidence(id1);
        emit log_named_uint("challengeEvidence gas", before - gasleft());

        before = gasleft();
        vm.prank(frank);
        gate.resolveEvidenceChallenge(id1, false);
        emit log_named_uint("resolveEvidenceChallenge gas", before - gasleft());

        before = gasleft();
        vm.prank(frank);
        gate.flagThreat(eve, REASON_SCAM);
        emit log_named_uint("flagThreat gas", before - gasleft());

        before = gasleft();
        vm.prank(frank);
        gate.registerMemoryGateway();
        emit log_named_uint("registerMemoryGateway gas", before - gasleft());

        before = gasleft();
        vm.prank(frank);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
        emit log_named_uint("anchorMemoryViaGateway gas", before - gasleft());

        before = gasleft();
        vm.prank(alice);
        gate.bindPQKey(PQ_KEY);
        emit log_named_uint("bindPQKey gas", before - gasleft());
    }
}
