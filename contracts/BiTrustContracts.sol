// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Behavior Data Chain. A block can contain one or many interaction
/// leaves; singleton blocks remain available for small demonstrations.
contract BDC_Contract {
    struct InteractionData {
        string v_i;
        string v_j;
        uint256 timestamp;
        bool success;
        bytes32 leafHash;
    }

    address public immutable owner;
    mapping(address => bool) public authorizedSubmitters;
    InteractionData[] public interactions;
    mapping(uint256 => bytes32) public blockMerkleRoots;
    mapping(uint256 => uint256) public blockLeafCounts;
    uint256 public currentBlockID;

    event SubmitterAuthorizationChanged(address indexed account, bool authorized);
    event BlockCommitted(uint256 indexed blockID, bytes32 merkleRoot, uint256 leafCount);
    event BlockAdded(uint256 indexed blockID, uint256 indexed leafIndex, string v_i, string v_j,
                     uint256 timestamp, bool success, bytes32 leafHash, bytes32 merkleRoot);

    modifier onlyOwner() { require(msg.sender == owner, "owner only"); _; }
    modifier onlySubmitter() { require(authorizedSubmitters[msg.sender], "submitter only"); _; }

    constructor() { owner = msg.sender; authorizedSubmitters[msg.sender] = true; }

    function setSubmitter(address account, bool authorized) external onlyOwner {
        authorizedSubmitters[account] = authorized;
        emit SubmitterAuthorizationChanged(account, authorized);
    }

    function leafHash(string memory vi, string memory vj, uint256 timestamp, bool success)
        public pure returns (bytes32)
    {
        return keccak256(abi.encodePacked(vi, vj, timestamp, success));
    }

    function addBlock(string calldata vi, string calldata vj, uint256 timestamp, bool success)
        external onlySubmitter returns (uint256 blockID, bytes32 root)
    {
        string[] memory vis = new string[](1);
        string[] memory vjs = new string[](1);
        uint256[] memory timestamps = new uint256[](1);
        bool[] memory outcomes = new bool[](1);
        vis[0] = vi; vjs[0] = vj; timestamps[0] = timestamp; outcomes[0] = success;
        return _addBatch(vis, vjs, timestamps, outcomes);
    }

    function addBatch(string[] calldata vis, string[] calldata vjs, uint256[] calldata timestamps,
                      bool[] calldata outcomes) external onlySubmitter returns (uint256 blockID, bytes32 root)
    {
        require(vis.length > 0 && vis.length == vjs.length && vis.length == timestamps.length &&
                vis.length == outcomes.length, "invalid batch");
        string[] memory visMem = vis;
        string[] memory vjsMem = vjs;
        uint256[] memory timestampsMem = timestamps;
        bool[] memory outcomesMem = outcomes;
        return _addBatch(visMem, vjsMem, timestampsMem, outcomesMem);
    }

    function _addBatch(string[] memory vis, string[] memory vjs, uint256[] memory timestamps, bool[] memory outcomes)
        internal returns (uint256 blockID, bytes32 root)
    {
        bytes32[] memory leaves = new bytes32[](vis.length);
        for (uint256 i; i < vis.length; ++i) {
            leaves[i] = leafHash(vis[i], vjs[i], timestamps[i], outcomes[i]);
            interactions.push(InteractionData(vis[i], vjs[i], timestamps[i], outcomes[i], leaves[i]));
        }
        root = _merkleRoot(leaves);
        blockID = ++currentBlockID;
        blockMerkleRoots[blockID] = root;
        blockLeafCounts[blockID] = leaves.length;
        emit BlockCommitted(blockID, root, leaves.length);
        for (uint256 i; i < leaves.length; ++i) {
            emit BlockAdded(blockID, i, vis[i], vjs[i], timestamps[i], outcomes[i], leaves[i], root);
        }
    }

    function _merkleRoot(bytes32[] memory nodes) internal pure returns (bytes32) {
        while (nodes.length > 1) {
            uint256 nextLength = (nodes.length + 1) / 2;
            bytes32[] memory next = new bytes32[](nextLength);
            for (uint256 i; i < nodes.length; i += 2) {
                bytes32 right = i + 1 < nodes.length ? nodes[i + 1] : nodes[i];
                next[i / 2] = keccak256(abi.encodePacked(nodes[i], right));
            }
            nodes = next;
        }
        return nodes[0];
    }

    function getMerkleRoot(uint256 blockID) external view returns (bytes32) { return blockMerkleRoots[blockID]; }
}

/// @notice Reputation Evaluation Chain. Cross-chain roots are committed by
/// explicitly authorized relayers before a leaf can be synchronized.
contract REC_Contract {
    struct ReputationState {
        uint256 score; uint256 confidence; uint256 lastUpdateTime; uint256 bdcBlockID;
    }

    address public immutable owner;
    mapping(address => bool) public authorizedRelayers;
    mapping(uint256 => bytes32) public committedBDCRoots;
    mapping(uint256 => uint256) public committedLeafCounts;
    mapping(bytes32 => bool) public syncedLeaves;
    mapping(bytes32 => ReputationState) public reputations;
    mapping(uint256 => bytes32) public checkpointRoots;

    event RelayerAuthorizationChanged(address indexed account, bool authorized);
    event BDCRootCommitted(uint256 indexed blockID, bytes32 root, uint256 leafCount);
    event ReputationUpdated(string v_i, string v_j, uint256 score, uint256 timestamp, uint256 blockID);
    event CheckpointCommitted(uint256 indexed bdcHeight, bytes32 stateRoot);

    modifier onlyOwner() { require(msg.sender == owner, "owner only"); _; }
    modifier onlyRelayer() { require(authorizedRelayers[msg.sender], "relayer only"); _; }

    constructor() { owner = msg.sender; authorizedRelayers[msg.sender] = true; }

    function setRelayer(address account, bool authorized) external onlyOwner {
        authorizedRelayers[account] = authorized;
        emit RelayerAuthorizationChanged(account, authorized);
    }

    /// @dev In production this is fed by a light client or threshold-RSU oracle.
    function commitBDCRoot(uint256 blockID, bytes32 root, uint256 leafCount) external onlyRelayer {
        require(root != bytes32(0) && leafCount > 0, "invalid root");
        require(committedBDCRoots[blockID] == bytes32(0), "root already committed");
        committedBDCRoots[blockID] = root;
        committedLeafCounts[blockID] = leafCount;
        emit BDCRootCommitted(blockID, root, leafCount);
    }

    function verifyMerkleProof(bytes32 leaf, uint256 leafIndex, bytes32[] calldata proof, bytes32 root)
        public pure returns (bool)
    {
        bytes32 computed = leaf;
        for (uint256 i; i < proof.length; ++i) {
            computed = leafIndex % 2 == 0
                ? keccak256(abi.encodePacked(computed, proof[i]))
                : keccak256(abi.encodePacked(proof[i], computed));
            leafIndex /= 2;
        }
        return computed == root;
    }

    function syncInteraction(uint256 blockID, uint256 leafIndex, string calldata vi, string calldata vj,
                             uint256 newScore, uint256 newConfidence, uint256 timestamp, bool success,
                             bytes32[] calldata proof) external onlyRelayer {
        bytes32 root = committedBDCRoots[blockID];
        require(root != bytes32(0) && leafIndex < committedLeafCounts[blockID], "uncommitted BDC block");
        bytes32 leaf = keccak256(abi.encodePacked(vi, vj, timestamp, success));
        bytes32 syncKey = keccak256(abi.encodePacked(blockID, leafIndex, leaf));
        require(!syncedLeaves[syncKey], "leaf already synchronized");
        require(verifyMerkleProof(leaf, leafIndex, proof, root), "invalid Merkle proof");

        bytes32 pairKey = keccak256(abi.encodePacked(vi, vj));
        ReputationState storage state = reputations[pairKey];
        // Rule 1 + Rule 2: preserve signed BDC time; break ties by BDC block ID.
        require(timestamp > state.lastUpdateTime ||
                (timestamp == state.lastUpdateTime && blockID > state.bdcBlockID), "stale update");
        syncedLeaves[syncKey] = true;
        state.score = newScore; state.confidence = newConfidence;
        state.lastUpdateTime = timestamp; state.bdcBlockID = blockID;
        emit ReputationUpdated(vi, vj, newScore, timestamp, blockID);
    }

    function commitCheckpoint(uint256 bdcHeight, bytes32 stateRoot) external onlyRelayer {
        checkpointRoots[bdcHeight] = stateRoot;
        emit CheckpointCommitted(bdcHeight, stateRoot);
    }

    function queryRep(string calldata vi, string calldata vj) external view returns (uint256, uint256, uint256) {
        ReputationState memory state = reputations[keccak256(abi.encodePacked(vi, vj))];
        return (state.score, state.confidence, state.lastUpdateTime);
    }
}
