// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/TransKuroGate.sol";

/// @notice Minimal ERC-721 stand-in for the SPACE ID Agent ID contract
///         (same pattern as TransKuroGate.t.sol; test files cannot share it).
contract MockAgentIdPassport {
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

/// @notice Tests for the TransKuroGate Safety Passport (Phase 1, 11 layers):
///         Spend Governor, Liveness, Validation, Memory Integrity,
///         Scoped Keys, Version Accountability, PQ record, Safety Score
///         and canTrust. The 49 v1 tests in TransKuroGate.t.sol are untouched
///         and must stay green alongside these.
contract TransKuroGatePassportTest is Test {
    TransKuroGate gate;
    MockAgentIdPassport agentId;

    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    address carol = address(0xCA901);
    address eve = address(0xE9E);
    address frank = address(0xF0A0);
    address dave = address(0xDA9E); // holds no Agent ID

    bytes32 constant REQ_HASH = keccak256("validation-request-1");
    bytes32 constant REQ_HASH_2 = keccak256("validation-request-2");
    bytes32 constant MEM_ROOT = keccak256("memory-root-1");
    bytes32 constant KEY_HASH = keccak256("session-key-1");
    bytes32 constant KEY_HASH_2 = keccak256("session-key-2");
    bytes32 constant VER_V1 = keccak256("model-v1.0");
    bytes32 constant VER_V2 = keccak256("model-v2.0");
    bytes32 constant ENDPOINT = keccak256("https://alice.agent.example");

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

    function setUp() public {
        agentId = new MockAgentIdPassport();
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

    /// @dev Frank as a trusted memory gateway: 3 SAFE attestations
    ///      (score >= 700, 3 attestors) then registerMemoryGateway.
    ///      NOTE: the exact score depends on the attestors' own
    ///      scores (a 750-scored attestor weighs 150), so assert
    ///      isTrusted, not an exact number.
    function _frankTrustedGateway() internal {
        vm.prank(bob);
        gate.attest(frank, 1, bytes32(0), "");
        vm.prank(carol);
        gate.attest(frank, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(frank, 1, bytes32(0), "");
        assertTrue(gate.isTrusted(frank));
        vm.prank(frank);
        gate.registerMemoryGateway();
    }

    function _alicePolicy() internal {
        vm.prank(alice);
        gate.setSpendPolicy(1 ether, 10 ether, 5 ether);
    }

    function _aliceDeposit(uint256 amount) internal {
        vm.prank(alice);
        gate.deposit{value: amount}();
    }

    /// @dev Validation score 90 for alice (requested by bob, answered
    ///      by carol with the exact stake).
    function _aliceValidated90() internal {
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://request-1");
        vm.prank(carol);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(uint256(0x9E5)), "ipfs://response-1"
        );
    }

    /// @dev Full-stack agent: every layer maxed.
    ///      Expected Safety Score = 225 (rep) + 200 (gov) + 100 (live)
    ///      + 100 (val) + 100 (mem) + 100 (keys) + 100 (version) = 925.
    function _fullStackAlice() internal {
        _aliceRep750();
        _alicePolicy();
        vm.prank(alice);
        gate.allowRecipient(bob);
        _aliceDeposit(10 ether);
        vm.prank(alice);
        gate.heartbeat(ENDPOINT);
        _aliceValidated90();
        // Tier-2 memory via a TRUSTED gateway (frank) = 100 pts.
        // (Self-anchored tier-2 is only 50 pts — see test_memoryAnchorTier2.)
        _frankTrustedGateway();
        vm.prank(frank);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);
        address[] memory targets = new address[](1);
        targets[0] = address(0xBEEF);
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = bytes4(0x12345678);
        vm.prank(alice);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);
        vm.prank(alice);
        gate.logVersion(VER_V1, 1, "model v1.0");
    }

    // ---- Spend Governor ----

    function test_governorSetPolicySuccess() public {
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit SpendPolicySet(alice, 1 ether, 10 ether, 5 ether);
        gate.setSpendPolicy(1 ether, 10 ether, 5 ether);

        // Caps set, no allowlist -> governor component 120.
        assertEq(gate.safetyScoreOf(alice), 150 + 120);
        // A spend within the policy now succeeds.
        _aliceDeposit(10 ether);
        vm.prank(alice);
        gate.spend(bob, 0.5 ether);
        assertEq(gate.vaultBalanceOf(alice), 9.5 ether);
    }

    function test_governorSetPolicyRevertsForNonHolder() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.setSpendPolicy(1 ether, 10 ether, 5 ether);
    }

    function test_governorSetPolicyRevertsInvalidCap() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidCap.selector);
        gate.setSpendPolicy(2 ether, 1 ether, 1 ether); // perTx > daily
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidCap.selector);
        gate.setSpendPolicy(1 ether, 1 ether, 2 ether); // hourly > daily
    }

    function test_governorZeroCapsFailClosed() public {
        vm.prank(alice);
        gate.setSpendPolicy(0, 0, 0);
        _aliceDeposit(1 ether);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.SpendCapExceeded.selector);
        gate.spend(bob, 0.1 ether);
    }

    function test_governorDepositAndBalance() public {
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit Deposited(alice, 3 ether);
        gate.deposit{value: 3 ether}();
        assertEq(gate.vaultBalanceOf(alice), 3 ether);
    }

    function test_governorDepositRevertsForNonHolder() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.deposit{value: 1 ether}();
    }

    function test_governorSpendWithinCaps() public {
        _alicePolicy();
        _aliceDeposit(10 ether);
        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit SpendExecuted(alice, bob, 0.5 ether);
        gate.spend(bob, 0.5 ether);

        assertEq(gate.vaultBalanceOf(alice), 9.5 ether);
        assertEq(bob.balance, 100.5 ether);
        uint256 day = block.timestamp / 1 days;
        uint256 hour = block.timestamp / 1 hours;
        assertEq(gate.spentToday(alice, day), 0.5 ether);
        assertEq(gate.spentHour(alice, hour), 0.5 ether);
        assertEq(gate.spendCountHour(alice, hour), 1);
    }

    function test_governorSpendRevertsPerTxCap() public {
        _alicePolicy();
        _aliceDeposit(10 ether);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.SpendCapExceeded.selector);
        gate.spend(bob, 1.0001 ether);
    }

    function test_governorSpendRevertsDailyCap() public {
        vm.prank(alice);
        gate.setSpendPolicy(1 ether, 1 ether, 1 ether);
        _aliceDeposit(10 ether);
        vm.prank(alice);
        gate.spend(bob, 0.6 ether);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.SpendCapExceeded.selector);
        gate.spend(bob, 0.5 ether); // 0.6 + 0.5 > 1 daily
    }

    function test_governorSpendRevertsHourlyCap() public {
        vm.prank(alice);
        gate.setSpendPolicy(1 ether, 10 ether, 1 ether);
        _aliceDeposit(10 ether);
        vm.prank(alice);
        gate.spend(bob, 0.6 ether);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.SpendCapExceeded.selector);
        gate.spend(bob, 0.5 ether); // 0.6 + 0.5 > 1 hourly
    }

    function test_governorSpendRevertsNoPolicy() public {
        vm.prank(bob); // bob holds an Agent ID but has no policy
        vm.expectRevert(TransKuroGate.NoSpendPolicy.selector);
        gate.spend(alice, 0.1 ether);
    }

    function test_governorSpendRevertsForNonHolder() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.spend(alice, 0.1 ether);
    }

    function test_governorSpendRevertsZeroAmount() public {
        _alicePolicy();
        _aliceDeposit(1 ether);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.SpendCapExceeded.selector);
        gate.spend(bob, 0);
    }

    function test_governorSpendRevertsInsufficientBalance() public {
        vm.prank(alice);
        gate.setSpendPolicy(10 ether, 100 ether, 100 ether);
        _aliceDeposit(1 ether);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InsufficientVaultBalance.selector);
        gate.spend(bob, 2 ether);
    }

    function test_governorSpendRevertsZeroRecipient() public {
        _alicePolicy();
        _aliceDeposit(1 ether);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.RecipientNotAllowed.selector);
        gate.spend(address(0), 0.1 ether);
    }

    function test_governorAllowlistRestricted() public {
        _alicePolicy();
        _aliceDeposit(10 ether);
        vm.prank(alice);
        gate.allowRecipient(bob);
        assertTrue(gate.isRecipientAllowed(alice, bob));
        assertFalse(gate.isRecipientAllowed(alice, carol));

        vm.prank(alice);
        vm.expectRevert(TransKuroGate.RecipientNotAllowed.selector);
        gate.spend(carol, 0.1 ether);

        vm.prank(alice);
        gate.spend(bob, 0.1 ether); // listed: ok
        assertEq(gate.vaultBalanceOf(alice), 9.9 ether);
    }

    function test_governorAllowlistOpenMode() public {
        _alicePolicy();
        _aliceDeposit(10 ether);
        // No recipients listed: open mode, anyone allowed.
        assertTrue(gate.isRecipientAllowed(alice, carol));
        vm.prank(alice);
        gate.spend(carol, 0.1 ether);
        assertEq(gate.vaultBalanceOf(alice), 9.9 ether);
    }

    function test_governorRemoveRecipientReopens() public {
        _alicePolicy();
        _aliceDeposit(10 ether);
        vm.prank(alice);
        gate.allowRecipient(bob);
        vm.prank(alice);
        gate.removeRecipient(bob);
        assertEq(gate.recipientCount(alice), 0);
        // Allowlist empty again: open mode.
        vm.prank(alice);
        gate.spend(carol, 0.1 ether);
    }

    function test_governorPauseBlocksSpend() public {
        _alicePolicy();
        _aliceDeposit(10 ether);
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit SpendPaused(alice, true);
        gate.setSpendPaused(true);

        vm.prank(alice);
        vm.expectRevert(TransKuroGate.GovernorPaused.selector);
        gate.spend(bob, 0.1 ether);

        vm.prank(alice);
        gate.setSpendPaused(false);
        vm.prank(alice);
        gate.spend(bob, 0.1 ether); // unpaused: ok
    }

    function test_governorPauseRevertsWithoutPolicy() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NoSpendPolicy.selector);
        gate.setSpendPaused(true);
    }

    function test_governorVelocityFreeze() public {
        vm.prank(alice);
        gate.setSpendPolicy(1 ether, 10 ether, 10 ether);
        _aliceDeposit(10 ether);
        for (uint256 i = 0; i < 10; i++) {
            vm.prank(alice);
            gate.spend(bob, 0.01 ether);
        }
        // The 10th spend froze the governor until the end of the hour.
        uint256 frozen = gate.frozenUntil(alice);
        assertGt(frozen, block.timestamp);

        vm.prank(alice);
        vm.expectRevert(TransKuroGate.GovernorFrozenError.selector);
        gate.spend(bob, 0.01 ether);

        // Next hour: unfrozen, counters reset.
        vm.warp(frozen);
        vm.prank(alice);
        gate.spend(bob, 0.01 ether);
        assertEq(gate.vaultBalanceOf(alice), 10 ether - 0.11 ether);
    }

    function test_governorWithdrawOwn() public {
        _alicePolicy();
        _aliceDeposit(5 ether);
        uint256 balBefore = alice.balance;
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit VaultWithdrawn(alice, 2 ether);
        gate.withdrawOwn(2 ether);
        assertEq(gate.vaultBalanceOf(alice), 3 ether);
        assertEq(alice.balance, balBefore + 2 ether);
    }

    function test_governorWithdrawOwnRevertsInsufficient() public {
        _alicePolicy();
        _aliceDeposit(1 ether);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InsufficientVaultBalance.selector);
        gate.withdrawOwn(2 ether);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InsufficientVaultBalance.selector);
        gate.withdrawOwn(0);
    }

    /// @dev Fuzz: spends can never push the daily total past the cap,
    ///      and vault accounting always balances.
    function testFuzz_governorSpendNeverExceedsCaps(uint256 amountRaw) public {
        _alicePolicy(); // perTx 1, daily 10, hourly 5
        _aliceDeposit(10 ether);
        uint256 amount = bound(amountRaw, 0, 2 ether);
        uint256 day = block.timestamp / 1 days;
        uint256 before = gate.vaultBalanceOf(alice);
        vm.prank(alice);
        try gate.spend(bob, amount) {
            assertLe(amount, 1 ether);
            assertEq(gate.vaultBalanceOf(alice), before - amount);
        } catch {
            assertTrue(amount == 0 || amount > 1 ether);
        }
        assertLe(gate.spentToday(alice, day), 10 ether);
        assertLe(gate.spentHour(alice, block.timestamp / 1 hours), 5 ether);
    }

    // ---- Liveness ----

    function test_livenessHeartbeatSuccess() public {
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit Heartbeat(alice, ENDPOINT, block.timestamp);
        gate.heartbeat(ENDPOINT);

        (uint8 status, uint256 daysSince, uint256 lastBeat, bytes32 endpoint) =
            gate.livenessOf(alice);
        assertEq(status, gate.LIVENESS_ALIVE());
        assertEq(daysSince, 0);
        assertEq(lastBeat, block.timestamp);
        assertEq(endpoint, ENDPOINT);
        assertEq(gate.lastHeartbeat(alice), block.timestamp);
        assertEq(gate.endpointHash(alice), ENDPOINT);
    }

    function test_livenessHeartbeatRevertsForNonHolder() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.heartbeat(ENDPOINT);
    }

    function test_livenessNeverStatus() public {
        (uint8 status, uint256 daysSince,,) = gate.livenessOf(dave);
        assertEq(status, gate.LIVENESS_NEVER());
        assertEq(daysSince, 0);
    }

    function test_livenessTransitions() public {
        vm.prank(alice);
        gate.heartbeat(bytes32(0));
        (uint8 s0,,,) = gate.livenessOf(alice);
        assertEq(s0, gate.LIVENESS_ALIVE());

        vm.warp(block.timestamp + 31 days);
        (uint8 s1, uint256 d1,,) = gate.livenessOf(alice);
        assertEq(s1, gate.LIVENESS_DORMANT());
        assertEq(d1, 31);

        vm.warp(block.timestamp + 60 days); // 91 days total
        (uint8 s2,,,) = gate.livenessOf(alice);
        assertEq(s2, gate.LIVENESS_DEAD());

        vm.prank(alice);
        gate.heartbeat(bytes32(0)); // re-heartbeat revives
        (uint8 s3,,,) = gate.livenessOf(alice);
        assertEq(s3, gate.LIVENESS_ALIVE());
    }

    // ---- Validation ----

    function test_validationHappyPath() public {
        vm.prank(bob);
        vm.expectEmit(true, true, true, true);
        emit ValidationRequested(REQ_HASH, bob, alice, "ipfs://request-1");
        gate.requestValidation(alice, REQ_HASH, "ipfs://request-1");

        vm.prank(carol);
        vm.expectEmit(true, true, true, true);
        emit ValidationResponded(
            REQ_HASH, carol, alice, 90, bytes32(uint256(0x9E5)), "ipfs://response-1"
        );
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(uint256(0x9E5)), "ipfs://response-1"
        );

        (uint256 score, bool has) = gate.validationScoreOf(alice);
        assertEq(score, 90);
        assertTrue(has);
        assertEq(gate.validationCountOf(alice), 1);
        // Validator / response hash / timestamp are asserted via the
        // ValidationResponded event above (same fields).
    }

    function test_validationRequestRevertsNonHolderSubject() public {
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.requestValidation(dave, REQ_HASH, "ipfs://r"); // dave: no Agent ID
    }

    function test_validationRequestRevertsNonHolderRequester() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
    }

    function test_validationRequestRevertsDuplicate() public {
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.ValidationRequestExists.selector);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r2");
    }

    function test_validationRespondRevertsWrongStake() public {
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(carol);
        vm.expectRevert(TransKuroGate.StakeMismatch.selector);
        gate.respondValidation{value: 0.002 ether}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );
        vm.prank(carol);
        vm.expectRevert(TransKuroGate.StakeMismatch.selector);
        gate.respondValidation{value: 0}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );
    }

    function test_validationRespondRevertsSelfValidation() public {
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(alice); // subject cannot validate itself
        vm.expectRevert(TransKuroGate.SelfValidation.selector);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );
    }

    function test_validationRespondRevertsDuplicate() public {
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(carol);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );
        vm.prank(eve);
        vm.expectRevert(TransKuroGate.AlreadyResponded.selector);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 80, bytes32(0), "ipfs://resp2"
        );
    }

    function test_validationRespondRevertsInvalidScore() public {
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(carol);
        vm.expectRevert(TransKuroGate.InvalidValidationScore.selector);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 101, bytes32(0), "ipfs://resp"
        );
    }

    function test_validationRespondRevertsNotFound() public {
        vm.prank(carol);
        vm.expectRevert(TransKuroGate.ValidationRequestNotFound.selector);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );
    }

    function test_validationStakeWithdraw() public {
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(carol);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );

        vm.prank(carol);
        vm.expectRevert(TransKuroGate.StakeLocked.selector);
        gate.withdrawValidationStake(REQ_HASH);

        vm.warp(block.timestamp + 7 days + 1);
        uint256 balBefore = carol.balance;
        vm.prank(carol);
        vm.expectEmit(true, true, false, true);
        emit ValidationStakeWithdrawn(REQ_HASH, carol, 0.001 ether);
        gate.withdrawValidationStake(REQ_HASH);
        assertEq(carol.balance, balBefore + 0.001 ether);

        vm.prank(carol);
        vm.expectRevert(TransKuroGate.AlreadyResponded.selector);
        gate.withdrawValidationStake(REQ_HASH);
    }

    function test_validationStakeWithdrawRevertsNotValidator() public {
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(carol);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );
        vm.warp(block.timestamp + 8 days);
        vm.prank(eve); // eve is not the validator
        vm.expectRevert(TransKuroGate.NotValidator.selector);
        gate.withdrawValidationStake(REQ_HASH);
    }

    /// @dev Fuzz: validation score bands map exactly to score totals.
    ///      Base reputation 500 -> component 150; validation >=80 -> +100,
    ///      50-79 -> +50, <50 -> +0 and a flat -100 penalty.
    function testFuzz_validationScoreBands(uint8 scoreRaw) public {
        uint8 score = uint8(bound(scoreRaw, 0, 100));
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(carol);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, score, bytes32(0), "ipfs://resp"
        );
        uint256 total = gate.safetyScoreOf(alice);
        if (score >= 80) assertEq(total, 250);
        else if (score >= 50) assertEq(total, 200);
        else assertEq(total, 50); // 150 + 0 - 100 penalty
    }

    // ---- Memory Integrity ----

    function test_memoryAnchorTier2() public {
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit MemoryAnchored(alice, MEM_ROOT, 2, 0);
        gate.anchorMemory(MEM_ROOT, 2, 0);

        (bytes32 root, uint8 tier, uint256 expiresAt, uint256 anchoredAt, bool q) =
            gate.memoryOf(alice);
        assertEq(root, MEM_ROOT);
        assertEq(tier, 2);
        assertEq(expiresAt, 0);
        assertEq(anchoredAt, block.timestamp);
        assertFalse(q);
        // Self-anchored tier-2 = 50 pts (only a trusted gateway's
        // tier-2 is 100) -> total = 150 (rep) + 50 = 200.
        assertEq(gate.safetyScoreOf(alice), 200);
    }

    function test_memoryAnchorTier2ViaGateway() public {
        _frankTrustedGateway();
        vm.prank(frank);
        vm.expectEmit(true, true, false, true);
        emit MemoryAnchoredByGateway(alice, frank, MEM_ROOT, 2, 0);
        gate.anchorMemoryViaGateway(alice, MEM_ROOT, 2, 0);

        (bytes32 root, uint8 tier,,, bool q) = gate.memoryOf(alice);
        assertEq(root, MEM_ROOT);
        assertEq(tier, 2);
        assertFalse(q);
        (address gw, bool verified, bool gwq, bool active) =
            gate.memoryGatewayOf(alice);
        assertEq(gw, frank);
        assertTrue(verified);
        assertFalse(gwq);
        assertTrue(active);
        // Gateway tier-2 = 100 pts -> total = 150 + 100 = 250.
        assertEq(gate.safetyScoreOf(alice), 250);
    }

    function test_memoryAnchorTiers() public {
        vm.prank(alice);
        gate.anchorMemory(MEM_ROOT, 1, 0);
        assertEq(gate.safetyScoreOf(alice), 200); // 150 + 50

        vm.prank(alice);
        gate.anchorMemory(MEM_ROOT, 0, 0);
        assertEq(gate.safetyScoreOf(alice), 150); // tier 0 -> 0
    }

    function test_memoryAnchorRevertsInvalidTier() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidTrustTier.selector);
        gate.anchorMemory(MEM_ROOT, 3, 0);
    }

    function test_memoryAnchorRevertsForNonHolder() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.anchorMemory(MEM_ROOT, 2, 0);
    }

    function test_memoryQuarantine() public {
        vm.prank(alice);
        gate.anchorMemory(MEM_ROOT, 2, 0);
        assertEq(gate.safetyScoreOf(alice), 200); // self tier-2 = 50

        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit MemoryQuarantined(alice, true);
        gate.setMemoryQuarantined(true);
        assertEq(gate.safetyScoreOf(alice), 150); // quarantined -> 0

        vm.prank(alice);
        gate.setMemoryQuarantined(false);
        assertEq(gate.safetyScoreOf(alice), 200); // restored
    }

    function test_memoryQuarantineRevertsWithoutAnchor() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.NoMemoryAnchor.selector);
        gate.setMemoryQuarantined(true);
    }

    function test_memoryExpiry() public {
        vm.prank(alice);
        gate.anchorMemory(MEM_ROOT, 2, block.timestamp + 1 days);
        assertEq(gate.safetyScoreOf(alice), 200); // self tier-2 = 50
        vm.warp(block.timestamp + 2 days);
        assertEq(gate.safetyScoreOf(alice), 150); // expired -> 0
    }

    // ---- Scoped Keys ----

    function _keyArgs()
        internal
        pure
        returns (address[] memory targets, bytes4[] memory selectors)
    {
        targets = new address[](1);
        targets[0] = address(0xBEEF);
        selectors = new bytes4[](1);
        selectors[0] = bytes4(0x12345678);
    }

    function test_scopedKeyRegisterSuccess() public {
        (address[] memory targets, bytes4[] memory selectors) = _keyArgs();
        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit ScopedKeyRegistered(alice, KEY_HASH, 1 ether, 0);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);

        assertTrue(gate.isKeyActive(KEY_HASH));
        TransKuroGate.ScopedKey memory k = gate.scopedKeyOf(KEY_HASH);
        assertEq(k.owner, alice);
        assertEq(k.cap, 1 ether);
        assertEq(k.expiresAt, 0);
        assertFalse(k.revoked);
        assertEq(gate.keyTargetsOf(KEY_HASH).length, 1);
        assertEq(gate.keyTargetsOf(KEY_HASH)[0], address(0xBEEF));
        assertEq(gate.keySelectorsOf(KEY_HASH)[0], bytes4(0x12345678));
        assertTrue(gate.hasActiveScopedKey(alice));
        assertEq(gate.safetyScoreOf(alice), 250); // 150 + 100 keys
    }

    function test_scopedKeyRegisterRevertsDuplicate() public {
        (address[] memory targets, bytes4[] memory selectors) = _keyArgs();
        vm.prank(alice);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.KeyExists.selector);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);
    }

    function test_scopedKeyRegisterRevertsZeroHash() public {
        (address[] memory targets, bytes4[] memory selectors) = _keyArgs();
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidKeyHash.selector);
        gate.registerScopedKey(bytes32(0), targets, selectors, 1 ether, 0);
    }

    function test_scopedKeyRegisterRevertsForNonHolder() public {
        (address[] memory targets, bytes4[] memory selectors) = _keyArgs();
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);
    }

    function test_scopedKeyRevoke() public {
        (address[] memory targets, bytes4[] memory selectors) = _keyArgs();
        vm.prank(alice);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);
        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit ScopedKeyRevoked(alice, KEY_HASH);
        gate.revokeScopedKey(KEY_HASH);
        assertFalse(gate.isKeyActive(KEY_HASH));
        assertFalse(gate.hasActiveScopedKey(alice));
        assertEq(gate.safetyScoreOf(alice), 150);
    }

    function test_scopedKeyRevokeRevertsNotOwner() public {
        (address[] memory targets, bytes4[] memory selectors) = _keyArgs();
        vm.prank(alice);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);
        vm.prank(bob);
        vm.expectRevert(TransKuroGate.NotKeyOwner.selector);
        gate.revokeScopedKey(KEY_HASH);
    }

    function test_scopedKeyRevokeRevertsNotFound() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.KeyNotFound.selector);
        gate.revokeScopedKey(KEY_HASH);
    }

    function test_scopedKeyExpiry() public {
        (address[] memory targets, bytes4[] memory selectors) = _keyArgs();
        vm.prank(alice);
        gate.registerScopedKey(
            KEY_HASH, targets, selectors, 1 ether, block.timestamp + 1 days
        );
        assertTrue(gate.isKeyActive(KEY_HASH));
        vm.warp(block.timestamp + 2 days);
        assertFalse(gate.isKeyActive(KEY_HASH));
        assertFalse(gate.hasActiveScopedKey(alice));
    }

    // ---- Version Accountability ----

    function test_versionFirstLog() public {
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit VersionLogged(alice, VER_V1, 1, "model v1.0");
        gate.logVersion(VER_V1, 1, "model v1.0");

        assertEq(gate.versionCountOf(alice), 1);
        (bytes32 vh, uint8 major, uint256 loggedAt) = gate.currentVersionOf(alice);
        assertEq(vh, VER_V1);
        assertEq(major, 1);
        assertEq(loggedAt, block.timestamp);
        assertFalse(gate.recertifyPending(alice));
        // Version component 100 -> total = 150 + 100 = 250.
        assertEq(gate.safetyScoreOf(alice), 250);
    }

    function test_versionMajorBumpDecaysReputation() public {
        _aliceRep750(); // ws 300, tw 300, score 750
        vm.prank(alice);
        gate.logVersion(VER_V1, 1, "model v1.0"); // first log: no decay
        assertEq(gate.scoreOf(alice), 750);

        vm.prank(alice);
        gate.logVersion(VER_V2, 2, "model v2.0"); // major bump
        // ws 300 -> 225, tw 300 -> 225: 500 + 500*225/525 = 714.
        assertEq(gate.scoreOf(alice), 714);
        assertTrue(gate.recertifyPending(alice));
        assertEq(gate.versionCountOf(alice), 2);
        // Version component 40 (pending) -> total = rep 714*300/1000=214 + 40 = 254.
        assertEq(gate.safetyScoreOf(alice), 254);
    }

    function test_versionMinorBumpNoDecayNoFlag() public {
        _aliceRep750();
        vm.prank(alice);
        gate.logVersion(VER_V1, 1, "model v1.0");
        vm.prank(alice);
        gate.logVersion(VER_V1, 1, "model v1.0 patch"); // same major
        assertEq(gate.scoreOf(alice), 750);
        assertFalse(gate.recertifyPending(alice));
        assertEq(gate.versionCountOf(alice), 2);
    }

    function test_versionPendingClearedBySafeAttestation() public {
        _aliceRep750();
        vm.prank(alice);
        gate.logVersion(VER_V1, 1, "v1");
        vm.prank(alice);
        gate.logVersion(VER_V2, 2, "v2");
        assertTrue(gate.recertifyPending(alice));

        // bob re-attests SAFE after the 7-day cooldown.
        vm.warp(block.timestamp + 8 days);
        vm.prank(bob);
        gate.attest(alice, 1, bytes32(0), "");
        assertFalse(gate.recertifyPending(alice));
    }

    function test_versionPendingClearedByValidation() public {
        _aliceRep750();
        vm.prank(alice);
        gate.logVersion(VER_V1, 1, "v1");
        vm.prank(alice);
        gate.logVersion(VER_V2, 2, "v2");
        assertTrue(gate.recertifyPending(alice));

        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        vm.prank(carol);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 60, bytes32(0), "ipfs://resp"
        );
        assertFalse(gate.recertifyPending(alice));
    }

    function test_versionRevertsInvalidMajor() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidMajor.selector);
        gate.logVersion(VER_V1, 0, "bad");
    }

    function test_versionRevertsForNonHolder() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.logVersion(VER_V1, 1, "v1");
    }

    // ---- PQ Readiness ----

    function test_pqBindSuccess() public {
        bytes32 pqHash = keccak256("pq-public-key");
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit PQKeyBound(alice, pqHash);
        gate.bindPQKey(pqHash);
        assertEq(gate.pqKeyHash(alice), pqHash);

        (,,,,,,,,,, bool pqBound) = gate.safetyBreakdownOf(alice);
        assertTrue(pqBound);
    }

    function test_pqBindRevertsZeroHash() public {
        vm.prank(alice);
        vm.expectRevert(TransKuroGate.InvalidKeyHash.selector);
        gate.bindPQKey(bytes32(0));
    }

    function test_pqBindRevertsForNonHolder() public {
        vm.prank(dave);
        vm.expectRevert(TransKuroGate.NotAgentIdHolder.selector);
        gate.bindPQKey(keccak256("pq"));
    }

    // ---- Safety Score + canTrust ----

    function test_scoreFreshAgentIs150() public view {
        // No evidence anywhere: reputation 500 -> 150, all others 0.
        assertEq(gate.safetyScoreOf(dave), 150);
    }

    function test_scoreFullStackIs925() public {
        _fullStackAlice();
        // 225 (rep) + 200 (gov) + 100 (live) + 100 (val) + 100 (mem)
        // + 100 (keys) + 100 (version) = 925.
        // (Design report §5 said 825 — arithmetic slip; the weights
        // sum to 1000 and the components above add to 925.)
        assertEq(gate.safetyScoreOf(alice), 925);

        (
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
        ) = gate.safetyBreakdownOf(alice);
        assertEq(total, 925);
        assertEq(rep, 225);
        assertEq(gov, 200);
        assertEq(live, 100);
        assertEq(val, 100);
        assertEq(mem, 100);
        assertEq(keys, 100);
        assertEq(ver, 100);
        assertFalse(threat);
        assertFalse(recert);
        assertFalse(pq);
        assertFalse(gate.isThreatListed(alice)); // reserved hook: never set in v1
    }

    function test_scoreGovernorComponentBands() public {
        // No policy -> governor 0.
        assertEq(gate.safetyScoreOf(alice), 150);

        // Policy, caps set, no allowlist -> 120.
        _alicePolicy();
        assertEq(gate.safetyScoreOf(alice), 150 + 120);

        // Allowlist non-empty -> +80 = 200.
        vm.prank(alice);
        gate.allowRecipient(bob);
        assertEq(gate.safetyScoreOf(alice), 150 + 200);

        // Paused -> 0 again.
        vm.prank(alice);
        gate.setSpendPaused(true);
        assertEq(gate.safetyScoreOf(alice), 150);
    }

    function test_canTrustOk() public {
        _fullStackAlice();
        (bool ok, uint8 reason, uint256 score) = gate.canTrust(alice, 0.5 ether);
        assertTrue(ok);
        assertEq(reason, gate.REASON_OK());
        assertEq(score, 925);
    }

    function test_canTrustScoreTooLow() public {
        // bob: alive only -> 150 + 100 = 250 < 700.
        vm.prank(bob);
        gate.heartbeat(bytes32(0));
        (bool ok, uint8 reason, uint256 score) = gate.canTrust(bob, 0.1 ether);
        assertFalse(ok);
        assertEq(reason, gate.REASON_SCORE_TOO_LOW());
        assertEq(score, 250);
    }

    function test_canTrustDormantOrDead() public {
        _fullStackAlice();
        vm.warp(block.timestamp + 31 days); // dormant
        (bool ok, uint8 reason,) = gate.canTrust(alice, 0.1 ether);
        assertFalse(ok);
        assertEq(reason, gate.REASON_DORMANT_OR_DEAD());

        vm.warp(block.timestamp + 60 days); // dead
        (ok, reason,) = gate.canTrust(alice, 0.1 ether);
        assertFalse(ok);
        assertEq(reason, gate.REASON_DORMANT_OR_DEAD());
    }

    function test_canTrustNeverAlive() public {
        // dave never heartbeated -> DORMANT_OR_DEAD fires before the
        // score check (reason order in the design).
        (bool ok, uint8 reason,) = gate.canTrust(dave, 0.1 ether);
        assertFalse(ok);
        assertEq(reason, gate.REASON_DORMANT_OR_DEAD());
    }

    function test_canTrustNoGovernor() public {
        // carol: rep 750 (225) + live + val + mem + keys + version
        // = 725 >= 700, but NO governor policy -> reason 3.
        vm.prank(alice);
        gate.attest(carol, 1, bytes32(0), "");
        vm.prank(bob);
        gate.attest(carol, 1, bytes32(0), "");
        vm.prank(eve);
        gate.attest(carol, 1, bytes32(0), "");
        assertEq(gate.scoreOf(carol), 750);

        vm.prank(carol);
        gate.heartbeat(bytes32(0));
        vm.prank(alice);
        gate.requestValidation(carol, REQ_HASH, "ipfs://r");
        vm.prank(bob);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );
        // Tier-2 memory via trusted gateway frank = 100 pts, so the
        // total stays 725 and the failure reason is NO_GOVERNOR.
        _frankTrustedGateway();
        vm.prank(frank);
        gate.anchorMemoryViaGateway(carol, MEM_ROOT, 2, 0);
        (address[] memory targets, bytes4[] memory selectors) = _keyArgs();
        vm.prank(carol);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);
        vm.prank(carol);
        gate.logVersion(VER_V1, 1, "v1");

        assertEq(gate.safetyScoreOf(carol), 725);
        (bool ok, uint8 reason, uint256 score) = gate.canTrust(carol, 0.1 ether);
        assertFalse(ok);
        assertEq(reason, gate.REASON_NO_GOVERNOR());
        assertEq(score, 725);
    }

    function test_canTrustCapTooLow() public {
        _fullStackAlice(); // perTxCap 1 ether
        (bool ok, uint8 reason,) = gate.canTrust(alice, 2 ether);
        assertFalse(ok);
        assertEq(reason, gate.REASON_CAP_TOO_LOW());

        // Within caps -> OK.
        (ok, reason,) = gate.canTrust(alice, 1 ether);
        assertTrue(ok);
        assertEq(reason, gate.REASON_OK());
    }

    function test_canTrustPaused() public {
        _fullStackAlice();
        vm.prank(alice);
        gate.setSpendPaused(true);
        (bool ok, uint8 reason,) = gate.canTrust(alice, 0.1 ether);
        assertFalse(ok);
        assertEq(reason, gate.REASON_PAUSED());
    }

    function test_canTrustDailyHeadroom() public {
        _fullStackAlice(); // perTx 1, daily 10, hourly 5 ether
        // Spend 9.5 ether across two hours (5 in hour 1, 4.5 in hour 2)
        // to stay under the per-tx cap and the velocity freeze.
        for (uint256 i = 0; i < 5; i++) {
            vm.prank(alice);
            gate.spend(bob, 1 ether);
        }
        vm.warp(block.timestamp + 1 hours + 1);
        for (uint256 i = 0; i < 4; i++) {
            vm.prank(alice);
            gate.spend(bob, 1 ether);
        }
        vm.prank(alice);
        gate.spend(bob, 0.5 ether);
        // 0.5 ether daily headroom left.
        (bool ok, uint8 reason,) = gate.canTrust(alice, 0.6 ether);
        assertFalse(ok);
        assertEq(reason, gate.REASON_CAP_TOO_LOW());
        (ok, reason,) = gate.canTrust(alice, 0.5 ether);
        assertTrue(ok);
        assertEq(reason, gate.REASON_OK());
    }

    /// @dev Fuzz: the Safety Score is always in [0, 1000], whatever
    ///      the agent's state.
    function testFuzz_safetyScoreAlwaysBounded(address subjectRaw) public {
        address subject = address(
            uint160(bound(uint160(subjectRaw), 1, type(uint160).max))
        );
        uint256 total = gate.safetyScoreOf(subject);
        assertGe(total, 0);
        assertLe(total, 1000);
    }

    // ---- gas measurements ----

    function test_passportGas() public {
        uint256 before;
        _alicePolicy();
        before = gasleft();
        vm.prank(alice);
        gate.setSpendPolicy(1 ether, 10 ether, 5 ether);
        emit log_named_uint("setSpendPolicy gas", before - gasleft());

        before = gasleft();
        vm.prank(alice);
        gate.deposit{value: 5 ether}();
        emit log_named_uint("deposit gas", before - gasleft());

        before = gasleft();
        vm.prank(alice);
        gate.spend(bob, 0.1 ether);
        emit log_named_uint("spend gas", before - gasleft());

        before = gasleft();
        vm.prank(alice);
        gate.heartbeat(ENDPOINT);
        emit log_named_uint("heartbeat gas", before - gasleft());

        before = gasleft();
        vm.prank(bob);
        gate.requestValidation(alice, REQ_HASH, "ipfs://r");
        emit log_named_uint("requestValidation gas", before - gasleft());

        before = gasleft();
        vm.prank(carol);
        gate.respondValidation{value: 0.001 ether}(
            REQ_HASH, 90, bytes32(0), "ipfs://resp"
        );
        emit log_named_uint("respondValidation gas", before - gasleft());

        before = gasleft();
        vm.prank(alice);
        gate.anchorMemory(MEM_ROOT, 2, 0);
        emit log_named_uint("anchorMemory gas", before - gasleft());

        (address[] memory targets, bytes4[] memory selectors) = _keyArgs();
        before = gasleft();
        vm.prank(alice);
        gate.registerScopedKey(KEY_HASH, targets, selectors, 1 ether, 0);
        emit log_named_uint("registerScopedKey gas", before - gasleft());

        before = gasleft();
        vm.prank(alice);
        gate.logVersion(VER_V1, 1, "v1");
        emit log_named_uint("logVersion gas", before - gasleft());

        before = gasleft();
        vm.prank(alice);
        gate.bindPQKey(keccak256("pq"));
        emit log_named_uint("bindPQKey gas", before - gasleft());

        before = gasleft();
        gate.safetyScoreOf(alice);
        emit log_named_uint("safetyScoreOf gas", before - gasleft());

        before = gasleft();
        gate.canTrust(alice, 0.1 ether);
        emit log_named_uint("canTrust gas", before - gasleft());
    }
}
