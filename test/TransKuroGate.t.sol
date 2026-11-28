// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/TransKuroGate.sol";

/// @notice Minimal ERC-721 stand-in for the SPACE ID Agent ID contract.
///         Only ownerOf / balanceOf are needed by TransKuroGate.
contract MockAgentId {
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

contract TransKuroGateTest is Test {
    TransKuroGate gate;
    MockAgentId agentId;

    address creator = address(0xC0E1);
    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    address carol = address(0xCA901);
    address eve = address(0xE9E);
    address frank = address(0xF0A0);
    address dave = address(0xDA9E); // holds no Agent ID

    bytes32 constant MINT_ID = keccak256("test-mint");
    address constant MINT_CONTRACT = address(0xBEEF);
    string constant SKILL = "solidity_auditor";
    string constant SKILL2 = "web3_audit";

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

    function setUp() public {
        agentId = new MockAgentId();
        gate = new TransKuroGate(address(agentId));
        agentId.mint(alice, 1);
        agentId.mint(bob, 2);
        agentId.mint(carol, 3);
        agentId.mint(eve, 4);
        agentId.mint(frank, 5);
        // dave gets nothing
    }

    // ---- constructor ----

    function test_constructorRevertsOnZeroAgentId() public {
        vm.expectRevert(TransKuroGate.InvalidAgentId.selector);
        new TransKuroGate(address(0));
    }

    function test_agentIdPinned() public view {
        assertEq(address(gate.AGENT_ID()), address(agentId));
    }

    // ---- createMint ----

    function test_createMintSuccess() public {
        vm.prank(creator);
        vm.expectEmit(true, true, true, true);
        emit MintCreated(MINT_ID, creator, MINT_CONTRACT, 5);
        gate.createMint(MINT_ID, MINT_CONTRACT, 5);

        TransKuroGate.Mint memory m = gate.getMint(MINT_ID);
        assertEq(m.creator, creator);
        assertEq(m.mintContract, MINT_CONTRACT);
        assertEq(m.maxClaims, 5);
        assertEq(m.claims, 0);
        assertEq(gate.totalMints(), 1);
        assertTrue(gate.mintExists(MINT_ID));
    }

    function test_createMintRevertsZeroMintId() public {
        vm.expectRevert(TransKuroGate.InvalidMintId.selector);
        gate.createMint(bytes32(0), MINT_CONTRACT, 5);
    }

    function test_createMintRevertsZeroMintContract() public {
        vm.expectRevert(TransKuroGate.InvalidMintContract.selector);
        gate.createMint(MINT_ID, address(0), 5);
    }

    function test_createMintRevertsZeroMaxClaims() public {
        vm.expectRevert(TransKuroGate.InvalidMaxClaims.selector);
        gate.createMint(MINT_ID, MINT_CONTRACT, 0);
    }

    function test_createMintRevertsDuplicate() public {
        gate.createMint(MINT_ID, MINT_CONTRACT, 5);
        vm.expectRevert(TransKuroGate.MintExists.selector);
        gate.createMint(MINT_ID, MINT_CONTRACT, 5);
    }

    // ---- claim ----

    function _createMint(uint256 maxClaims) internal {
        vm.prank(creator);
        gate.createMint(MINT_ID, MINT_CONTRACT, maxClaims);
    }

    function test_claimSuccess() public {
        _createMint(2);
        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit Claimed(MINT_ID, alice, 1);
        gate.claim(MINT_ID, 1);

        assertTrue(gate.hasClaimed(MINT_ID, alice));
        assertEq(gate.claimsOf(MINT_ID), 1);
        assertEq(gate.totalClaims(), 1);
    }

    function test_claimRevertsMintNotFound() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.MintNotFound.selector);
        gate.claim(MINT_ID, 1);
    }

    function test_claimRevertsForNonHolder() public {
        _createMint(5);
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotTokenOwner.selector);
        gate.claim(MINT_ID, 1); // token 1 belongs to alice, not dave
    }

    function test_claimRevertsForNonexistentToken() public {
        _createMint(5);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.NotTokenOwner.selector);
        gate.claim(MINT_ID, 999); // no such token
    }

    function test_claimRevertsDoubleClaim() public {
        _createMint(5);
        vm.prank(alice);
        gate.claim(MINT_ID, 1);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.AlreadyClaimed.selector);
        gate.claim(MINT_ID, 1);
    }

    function test_claimRevertsQuotaExhausted() public {
        _createMint(1);
        vm.prank(alice);
        gate.claim(MINT_ID, 1);
        // bob never claimed, but the quota is gone: QuotaExhausted, not
        // AlreadyClaimed — the check order matters (boundary: exactly
        // maxClaims claims are possible, never maxClaims + 1).
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.QuotaExhausted.selector);
        gate.claim(MINT_ID, 2);
    }

    function test_claimQuotaBoundaryExact() public {
        _createMint(2);
        vm.prank(alice);
        gate.claim(MINT_ID, 1);
        vm.prank(bob);
        gate.claim(MINT_ID, 2);
        assertEq(gate.claimsOf(MINT_ID), 2);
        vm.prank(carol);
        vm.expectRevert(TransKuroGate.QuotaExhausted.selector);
        gate.claim(MINT_ID, 3);
    }

    /// @dev Fuzz: with maxClaims in [1, 10] and 11 distinct holders, the
    ///      number of successful claims is exactly maxClaims — never more.
    function testFuzz_claimQuotaNeverExceeded(uint8 maxClaimsRaw) public {
        uint256 maxClaims = bound(maxClaimsRaw, 1, 10);
        bytes32 id = keccak256("fuzz-mint");
        vm.prank(creator);
        gate.createMint(id, MINT_CONTRACT, maxClaims);
        uint256 succeeded;
        for (uint256 i = 0; i < 11; i++) {
            address holder = address(uint160(0x1000 + i));
            agentId.mint(holder, 100 + i);
            vm.prank(holder);
            try gate.claim(id, 100 + i) {
                succeeded++;
            } catch {}
        }
        assertEq(succeeded, maxClaims);
        assertEq(gate.claimsOf(id), maxClaims);
        assertEq(gate.totalClaims(), maxClaims);
    }

    // ---- registerSkill ----

    function test_registerSkillSuccess() public {
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit SkillRegistered(alice, SKILL);
        gate.registerSkill(SKILL);

        assertTrue(gate.hasRegisteredSkill(alice, keccak256(bytes(SKILL))));
        assertTrue(gate.hasRegisteredSkillOf(alice, SKILL));
        assertEq(gate.totalSkillsRegistered(), 1);
    }

    function test_registerSkillRevertsForNonHolder() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.registerSkill(SKILL);
    }

    function test_registerSkillRevertsDuplicate() public {
        vm.prank(alice);
        gate.registerSkill(SKILL);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.SkillAlreadyRegistered.selector);
        gate.registerSkill(SKILL);
    }

    function test_registerSkillRevertsEmptySlug() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidSkillSlug.selector);
        gate.registerSkill("");
    }

    function test_registerSkillRevertsLongSlug() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidSkillSlug.selector);
        gate.registerSkill(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // 65 bytes
        );
    }

    // ---- attestSkill ----

    function _aliceRegistersSkill() internal {
        vm.prank(alice);
        gate.registerSkill(SKILL);
    }

    function test_attestSkillSuccess() public {
        _aliceRegistersSkill();
        vm.prank(bob);
        vm.expectEmit(true, true, false, true);
        emit SkillAttested(bob, alice, SKILL);
        gate.attestSkill(alice, SKILL);

        assertEq(gate.attestationCount(alice, keccak256(bytes(SKILL))), 1);
        assertEq(gate.attestationCountOfSkill(alice, SKILL), 1);
        assertTrue(gate.hasAttested(bob, alice, keccak256(bytes(SKILL))));
        assertTrue(gate.hasAttestedSkill(bob, alice, SKILL));
        assertEq(gate.totalAttestations(), 1);
    }

    function test_attestSkillRevertsForNonHolder() public {
        _aliceRegistersSkill();
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.attestSkill(alice, SKILL);
    }

    function test_attestSkillRevertsSelfAttestation() public {
        _aliceRegistersSkill();
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.SelfAttestation.selector);
        gate.attestSkill(alice, SKILL);
    }

    function test_attestSkillRevertsZeroAgent() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.InvalidAgent.selector);
        gate.attestSkill(address(0), SKILL);
    }

    function test_attestSkillRevertsSkillNotRegistered() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.SkillNotRegistered.selector);
        gate.attestSkill(alice, SKILL);
    }

    function test_attestSkillRevertsDoubleAttestation() public {
        _aliceRegistersSkill();
        vm.prank(bob);
        gate.attestSkill(alice, SKILL);
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.AlreadyAttested.selector);
        gate.attestSkill(alice, SKILL);
    }

    function test_attestSkillMultipleAttestersCount() public {
        _aliceRegistersSkill();
        vm.prank(bob);
        gate.attestSkill(alice, SKILL);
        vm.prank(carol);
        gate.attestSkill(alice, SKILL);
        assertEq(gate.attestationCountOfSkill(alice, SKILL), 2);
    }

    // ---- reputation: attest ----

    /// @dev Score anchors (weight 100 per fresh attestor):
    ///      1 SAFE = 500 + 500*100/400 = 625; 3 SAFE = 750; 1 BLOCK = 375.
    function test_attestSafeSuccess() public {
        vm.prank(bob);
        vm.expectEmit(true, true, false, true);
        emit Attested(bob, alice, 1, bytes32(uint256(0xE1)), "", 100);
        gate.attest(alice, 1, bytes32(uint256(0xE1)), "");

        assertEq(gate.scoreOf(alice), 625);
        assertEq(gate.attestationCountOf(alice), 1);
        assertEq(gate.totalReputationAttestations(), 1);
        TransKuroGate.Attestation memory a = gate.getAttestation(bob, alice);
        assertEq(a.verdict, 1);
        assertEq(a.weight, 100);
        assertEq(a.evidenceHash, bytes32(uint256(0xE1)));
        assertFalse(gate.isTrusted(alice)); // 1 attestor < 3
    }

    function test_attestBlockSuccess() public {
        vm.prank(bob);
        gate.attest(alice, -1, bytes32(0), "");
        assertEq(gate.scoreOf(alice), 375);
        assertEq(gate.attestationCountOf(alice), 1);
    }

    function test_attestHoldIsNeutral() public {
        vm.prank(bob);
        gate.attest(alice, 0, bytes32(0), "");
        assertEq(gate.scoreOf(alice), 500); // HOLD adds weight, zero sum
        assertEq(gate.attestationCountOf(alice), 1);
    }

    function test_attestNoEvidenceScoreIsNeutral() public {
        assertEq(gate.scoreOf(dave), 500);
        assertFalse(gate.isTrusted(dave));
        assertEq(gate.attestationCountOf(dave), 0);
    }

    function test_attestThreeSafeIsTrusted() public {
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(alice, 1, bytes32(0), "");
        assertEq(gate.scoreOf(alice), 750);
        assertTrue(gate.isTrusted(alice));
    }

    function test_attestTwoSafeNotTrustedDiversityGate() public {
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(alice, 1, bytes32(0), "");
        // Score hits exactly 700 (500 + 500*200/500) but only 2 attestors.
        assertEq(gate.scoreOf(alice), 700);
        assertFalse(gate.isTrusted(alice));
    }

    function test_attestRevertsForNonHolderAttestor() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.attest(alice, 1, bytes32(0), "");
    }

    function test_attestRevertsForNonHolderSubject() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.attest(dave, 1, bytes32(0), ""); // dave holds no Agent ID
    }

    function test_attestRevertsSelfAttestation() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.SelfAttestation.selector);
        gate.attest(alice, 1, bytes32(0), "");
    }

    function test_attestRevertsZeroSubject() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.InvalidAgent.selector);
        gate.attest(address(0), 1, bytes32(0), "");
    }

    function test_attestRevertsInvalidVerdict() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.InvalidVerdict.selector);
        gate.attest(alice, 2, bytes32(0), "");
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.InvalidVerdict.selector);
        gate.attest(alice, -2, bytes32(0), "");
    }

    function test_attestRevertsCooldownThenReplaces() public {
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        assertEq(gate.scoreOf(alice), 625);

        vm.prank(bob);
        vm.expectRevert(TransKuroGate.AttestCooldown.selector);
        gate.attest(alice, -1, bytes32(0), "");

        vm.warp(block.timestamp + 7 days + 1);
        vm.prank(bob);
        gate.attest(alice, -1, bytes32(0), "");
        // Old SAFE removed, BLOCK added: same attestor, still count 1.
        assertEq(gate.scoreOf(alice), 375);
        assertEq(gate.attestationCountOf(alice), 1);
        assertEq(gate.totalReputationAttestations(), 1);
    }

    function test_attestSkillTag() public {
        _aliceRegistersSkill();
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), SKILL);
        assertEq(gate.scoreOf(alice), 625);
        assertEq(gate.scoreOfSkill(alice, SKILL), 625);
        assertEq(gate.scoreOfSkill(alice, SKILL2), 500); // untagged skill: neutral
    }

    function test_attestSkillTagRevertsUnregistered() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.SkillNotRegistered.selector);
        gate.attest(alice, 1, bytes32(0), SKILL); // alice never registered it
    }

    function test_attestSkillChangeMovesBucket() public {
        vm.prank(alice);
        gate.registerSkill(SKILL);
        vm.prank(alice);
        gate.registerSkill(SKILL2);
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), SKILL);
        assertEq(gate.scoreOfSkill(alice, SKILL), 625);

        vm.warp(block.timestamp + 8 days);
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), SKILL2);
        assertEq(gate.scoreOfSkill(alice, SKILL), 500); // bucket emptied
        assertEq(gate.scoreOfSkill(alice, SKILL2), 625);
        assertEq(gate.scoreOf(alice), 625);
        assertEq(gate.attestationCountOf(alice), 1);
    }

    function test_attestWeightGrowsWithAttestorReputation() public {
        // Build bob's score to 750 with 3 SAFEs from alice, carol, eve.
        vm.prank(alice);
        gate.attest(bob, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(bob, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(bob, 1, bytes32(0), "");
        assertEq(gate.scoreOf(bob), 750);

        // Bob's weight is now 100 + (750-500)/5 = 150.
        vm.prank(bob);
        gate.attest(frank, 1, bytes32(0), "");
        TransKuroGate.Attestation memory a = gate.getAttestation(bob, frank);
        assertEq(a.weight, 150);
        // frank: 500 + 500*150/(150+300) = 666.
        assertEq(gate.scoreOf(frank), 666);
    }

    function test_attestDecayDriftsTowardNeutral() public {
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        assertEq(gate.scoreOf(alice), 625);

        uint256 start = block.timestamp;
        vm.warp(start + 30 days);
        uint256 after30 = gate.scoreOf(alice);
        assertLt(after30, 625);
        // ~594 actual: daily (v*995)/1000 truncation decays slightly
        // faster than exact 0.995^30 (~611).
        assertGt(after30, 580);

        vm.warp(start + 395 days);
        uint256 afterYear = gate.scoreOf(alice);
        // Daily truncation drives the aggregate to exactly 0 after ~1y
        // of inactivity, so the score returns fully to neutral 500.
        assertEq(afterYear, 500);
    }

    function test_attestMixedSafeAndBlock() public {
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(alice, -1, bytes32(0), "");
        // ws = 0, tw = 200 -> 500.
        assertEq(gate.scoreOf(alice), 500);
        assertEq(gate.attestationCountOf(alice), 2);
    }

    // ---- gas measurements ----

    function test_deployGas() public {
        uint256 before = gasleft();
        new TransKuroGate(address(agentId));
        emit log_named_uint("deploy gas", before - gasleft());
    }

    function test_claimGas() public {
        _createMint(5);
        uint256 before = gasleft();
        vm.prank(alice);
        gate.claim(MINT_ID, 1);
        emit log_named_uint("claim gas", before - gasleft());
    }

    function test_attestGas() public {
        _aliceRegistersSkill();
        uint256 before = gasleft();
        vm.prank(bob);
        gate.attestSkill(alice, SKILL);
        emit log_named_uint("attest gas", before - gasleft());
    }

    function test_reputationAttestGas() public {
        uint256 before = gasleft();
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        emit log_named_uint("reputation attest gas", before - gasleft());
    }
}
