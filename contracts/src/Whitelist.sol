// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Whitelist — Manual + Merkle whitelist with tiered access levels
/// @notice Add/remove addresses manually or verify via Merkle proof. Supports tiers (0=none, 1+).
contract Whitelist {
    address public owner;
    bytes32 public merkleRoot;
    uint256 public maxWhitelist;
    uint256 public whitelistCount;

    mapping(address => uint256) public tier; // 0 = not whitelisted
    mapping(address => bool) public merkleClaimed;

    event Added(address indexed account, uint256 tier);
    event Removed(address indexed account);
    event BatchAdded(uint256 count, uint256 tier);
    event MerkleRootSet(bytes32 indexed root);
    event MerkleClaimed(address indexed account, uint256 tier);
    event OwnershipTransferred(address indexed prev, address indexed next);

    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    constructor(uint256 _maxWhitelist) {
        owner = msg.sender;
        maxWhitelist = _maxWhitelist == 0 ? type(uint256).max : _maxWhitelist;
    }

    // ─── Manual ──────────────────────────────────────────────────────

    function add(address _account, uint256 _tier) external onlyOwner {
        require(_account != address(0), "zero address");
        require(_tier > 0, "zero tier");
        if (tier[_account] == 0) {
            require(whitelistCount < maxWhitelist, "max reached");
            whitelistCount++;
        }
        tier[_account] = _tier;
        emit Added(_account, _tier);
    }

    function addBatch(address[] calldata _accounts, uint256 _tier) external onlyOwner {
        require(_tier > 0, "zero tier");
        for (uint256 i; i < _accounts.length; i++) {
            require(_accounts[i] != address(0), "zero address");
            if (tier[_accounts[i]] == 0) {
                require(whitelistCount < maxWhitelist, "max reached");
                whitelistCount++;
            }
            tier[_accounts[i]] = _tier;
        }
        emit BatchAdded(_accounts.length, _tier);
    }

    function remove(address _account) external onlyOwner {
        require(tier[_account] > 0, "not whitelisted");
        tier[_account] = 0;
        whitelistCount--;
        emit Removed(_account);
    }

    // ─── Merkle ──────────────────────────────────────────────────────

    function setMerkleRoot(bytes32 _root) external onlyOwner {
        merkleRoot = _root;
        emit MerkleRootSet(_root);
    }

    function claimWhitelist(uint256 _tier, bytes32[] calldata _proof) external {
        require(!merkleClaimed[msg.sender], "already claimed");
        require(_tier > 0, "zero tier");
        require(merkleRoot != bytes32(0), "no merkle root");

        bytes32 leaf = keccak256(bytes.concat(keccak256(abi.encode(msg.sender, _tier))));
        require(_verify(_proof, leaf), "invalid proof");

        require(whitelistCount < maxWhitelist, "max reached");
        merkleClaimed[msg.sender] = true;
        tier[msg.sender] = _tier;
        whitelistCount++;
        emit MerkleClaimed(msg.sender, _tier);
    }

    function _verify(bytes32[] calldata proof, bytes32 leaf) internal view returns (bool) {
        bytes32 hash = leaf;
        for (uint256 i; i < proof.length; i++) {
            hash = hash < proof[i]
                ? keccak256(abi.encodePacked(hash, proof[i]))
                : keccak256(abi.encodePacked(proof[i], hash));
        }
        return hash == merkleRoot;
    }

    // ─── Views ───────────────────────────────────────────────────────

    function isWhitelisted(address _account) external view returns (bool) {
        return tier[_account] > 0;
    }

    function transferOwnership(address _newOwner) external onlyOwner {
        require(_newOwner != address(0), "zero address");
        emit OwnershipTransferred(owner, _newOwner);
        owner = _newOwner;
    }
}
