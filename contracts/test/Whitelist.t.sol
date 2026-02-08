// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/Whitelist.sol";

contract WhitelistTest is Test {
    Whitelist wl;
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address carol = makeAddr("carol");

    function setUp() public {
        wl = new Whitelist(0); // unlimited
    }

    // ─── Add ─────────────────────────────────────────────────────────
    function test_add() public {
        wl.add(alice, 1);
        assertEq(wl.tier(alice), 1);
        assertTrue(wl.isWhitelisted(alice));
        assertEq(wl.whitelistCount(), 1);
    }

    function test_add_upgradeTier() public {
        wl.add(alice, 1);
        wl.add(alice, 2);
        assertEq(wl.tier(alice), 2);
        assertEq(wl.whitelistCount(), 1); // not double counted
    }

    function test_add_zeroAddress() public {
        vm.expectRevert(bytes("zero address"));
        wl.add(address(0), 1);
    }

    function test_add_zeroTier() public {
        vm.expectRevert(bytes("zero tier"));
        wl.add(alice, 0);
    }

    function test_add_notOwner() public {
        vm.prank(alice);
        vm.expectRevert(bytes("not owner"));
        wl.add(bob, 1);
    }

    function test_add_maxReached() public {
        Whitelist limited = new Whitelist(1);
        limited.add(alice, 1);
        vm.expectRevert(bytes("max reached"));
        limited.add(bob, 1);
    }

    // ─── Batch ───────────────────────────────────────────────────────
    function test_addBatch() public {
        address[] memory addrs = new address[](3);
        addrs[0] = alice; addrs[1] = bob; addrs[2] = carol;
        wl.addBatch(addrs, 2);
        assertEq(wl.tier(alice), 2);
        assertEq(wl.tier(bob), 2);
        assertEq(wl.tier(carol), 2);
        assertEq(wl.whitelistCount(), 3);
    }

    function test_addBatch_zeroTier() public {
        address[] memory addrs = new address[](1);
        addrs[0] = alice;
        vm.expectRevert(bytes("zero tier"));
        wl.addBatch(addrs, 0);
    }

    function test_addBatch_zeroAddress() public {
        address[] memory addrs = new address[](1);
        addrs[0] = address(0);
        vm.expectRevert(bytes("zero address"));
        wl.addBatch(addrs, 1);
    }

    // ─── Remove ──────────────────────────────────────────────────────
    function test_remove() public {
        wl.add(alice, 1);
        wl.remove(alice);
        assertFalse(wl.isWhitelisted(alice));
        assertEq(wl.whitelistCount(), 0);
    }

    function test_remove_notWhitelisted() public {
        vm.expectRevert(bytes("not whitelisted"));
        wl.remove(alice);
    }

    function test_remove_notOwner() public {
        wl.add(alice, 1);
        vm.prank(alice);
        vm.expectRevert(bytes("not owner"));
        wl.remove(alice);
    }

    // ─── Merkle ──────────────────────────────────────────────────────
    function _buildTree() internal pure returns (bytes32 root, bytes32[] memory proof) {
        // alice tier=1, bob tier=2
        bytes32 leafA = keccak256(bytes.concat(keccak256(abi.encode(address(0x328809Bc894f92807417D2dAD6b7C998c1aFdac6), uint256(1)))));
        bytes32 leafB = keccak256(bytes.concat(keccak256(abi.encode(address(0x1D96F2f6BeF1202E4Ce1Ff6Dad0c2CB002861d3e), uint256(2)))));

        if (leafA < leafB) {
            root = keccak256(abi.encodePacked(leafA, leafB));
        } else {
            root = keccak256(abi.encodePacked(leafB, leafA));
        }

        proof = new bytes32[](1);
        proof[0] = leafB; // proof for leafA
    }

    function test_merkle_claim() public {
        // Use deterministic addresses
        address aliceAddr = address(0x328809Bc894f92807417D2dAD6b7C998c1aFdac6);
        address bobAddr = address(0x1D96F2f6BeF1202E4Ce1Ff6Dad0c2CB002861d3e);

        bytes32 leafA = keccak256(bytes.concat(keccak256(abi.encode(aliceAddr, uint256(1)))));
        bytes32 leafB = keccak256(bytes.concat(keccak256(abi.encode(bobAddr, uint256(2)))));

        bytes32 root;
        if (leafA < leafB) {
            root = keccak256(abi.encodePacked(leafA, leafB));
        } else {
            root = keccak256(abi.encodePacked(leafB, leafA));
        }

        wl.setMerkleRoot(root);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leafB;

        vm.prank(aliceAddr);
        wl.claimWhitelist(1, proof);
        assertEq(wl.tier(aliceAddr), 1);
        assertTrue(wl.merkleClaimed(aliceAddr));
    }

    function test_merkle_alreadyClaimed() public {
        (bytes32 root, bytes32[] memory proof) = _buildTree();
        wl.setMerkleRoot(root);
        address aliceAddr = address(0x328809Bc894f92807417D2dAD6b7C998c1aFdac6);

        vm.startPrank(aliceAddr);
        wl.claimWhitelist(1, proof);
        vm.expectRevert(bytes("already claimed"));
        wl.claimWhitelist(1, proof);
        vm.stopPrank();
    }

    function test_merkle_noRoot() public {
        bytes32[] memory proof = new bytes32[](0);
        vm.prank(alice);
        vm.expectRevert(bytes("no merkle root"));
        wl.claimWhitelist(1, proof);
    }

    function test_merkle_invalidProof() public {
        wl.setMerkleRoot(bytes32(uint256(1)));
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = bytes32(uint256(99));
        vm.prank(alice);
        vm.expectRevert(bytes("invalid proof"));
        wl.claimWhitelist(1, proof);
    }

    function test_merkle_zeroTier() public {
        wl.setMerkleRoot(bytes32(uint256(1)));
        bytes32[] memory proof = new bytes32[](0);
        vm.prank(alice);
        vm.expectRevert(bytes("zero tier"));
        wl.claimWhitelist(0, proof);
    }

    function test_setMerkleRoot() public {
        bytes32 root = bytes32(uint256(42));
        wl.setMerkleRoot(root);
        assertEq(wl.merkleRoot(), root);
    }

    // ─── Views & Ownership ──────────────────────────────────────────
    function test_isWhitelisted_false() public view {
        assertFalse(wl.isWhitelisted(alice));
    }

    function test_transferOwnership() public {
        wl.transferOwnership(alice);
        assertEq(wl.owner(), alice);
    }

    function test_transferOwnership_zero() public {
        vm.expectRevert(bytes("zero address"));
        wl.transferOwnership(address(0));
    }

    function test_transferOwnership_notOwner() public {
        vm.prank(alice);
        vm.expectRevert(bytes("not owner"));
        wl.transferOwnership(alice);
    }
}
