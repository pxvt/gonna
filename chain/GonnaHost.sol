// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Test implementation of the four contracts gonna needs (appendix F.1), for chaintest mode.
// The production contracts belong to lidan.

abstract contract HostRole {
    mapping(address => bool) public isHost;

    constructor(address[] memory hosts) {
        for (uint256 i = 0; i < hosts.length; i++) isHost[hosts[i]] = true;
    }

    modifier onlyHost() {
        require(isHost[msg.sender], "HOST_ROLE required");
        _;
    }
}

contract IdentityRegistry is HostRole {
    struct Identity { bytes pubKey; uint8 alg; bool exists; }
    mapping(string => Identity) private ids;

    constructor(address[] memory hosts) HostRole(hosts) {}

    function register(string calldata id, bytes calldata pubKey, uint8 alg) external onlyHost {
        ids[id] = Identity(pubKey, alg, true);
    }

    function getIdentity(string calldata id) external view returns (bytes memory, uint8, bool) {
        Identity storage i = ids[id];
        return (i.pubKey, i.alg, i.exists);
    }
}

contract RevocationList is HostRole {
    mapping(string => bool) private revoked;
    event RevocationChanged(bytes32 indexed idHash, bool revoked, address host);

    constructor(address[] memory hosts) HostRole(hosts) {}

    function setRevoked(string calldata id, bool value) external onlyHost {
        revoked[id] = value;
        emit RevocationChanged(keccak256(bytes(id)), value, msg.sender);
    }

    function isRevoked(string calldata id) external view returns (bool) {
        return revoked[id];
    }
}

contract EvidenceLog is HostRole {
    struct Batch { bytes32 root; uint64 count; address host; uint64 ts; }
    Batch[] private batches;
    event DecisionAnchored(bytes32 indexed evidenceHash, address host, uint256 blockNo);
    event BatchAnchored(uint256 indexed batchId, bytes32 root, address host);

    constructor(address[] memory hosts) HostRole(hosts) {}

    function anchorDecision(bytes32 evidenceHash) external onlyHost returns (uint256) {
        emit DecisionAnchored(evidenceHash, msg.sender, block.number);
        return block.number;
    }

    function anchorBatch(bytes32 root, uint64 count, uint64, uint64) external onlyHost returns (uint256 id) {
        batches.push(Batch(root, count, msg.sender, uint64(block.timestamp)));
        id = batches.length;
        emit BatchAnchored(id, root, msg.sender);
    }

    function getBatch(uint256 id) external view returns (bytes32, uint64, address, uint64) {
        Batch storage b = batches[id - 1];
        return (b.root, b.count, b.host, b.ts);
    }
}

contract PolicyContract is HostRole {
    uint32 private version;
    bytes32 private bundleHash;
    bytes32[] private off;
    event PolicyPublished(uint32 version, bytes32 bundleHash, address host);

    constructor(address[] memory hosts) HostRole(hosts) {}

    function publish(uint32 v, bytes32 hash, bytes32[] calldata disabledRuleIdHashes) external onlyHost {
        require(v > version, "version must increase");
        version = v;
        bundleHash = hash;
        off = disabledRuleIdHashes;
        emit PolicyPublished(v, hash, msg.sender);
    }

    function current() external view returns (uint32, bytes32) {
        return (version, bundleHash);
    }

    // Extension to appendix F.1: lets a restarted Host recover which rules are off.
    function disabled() external view returns (bytes32[] memory) {
        return off;
    }
}
