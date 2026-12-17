// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {ABI, CallParams, IBartender, OracleCert, OracleConfig} from "lyquor-eth/primitives.sol";
import {Crypto} from "lyquor-eth/crypto.sol";
import {Oracle} from "lyquor-eth/oracle.sol";

/// Verifies certificates issued by a source Lyquid. No target-side sequencer is required.
contract TargetReceiver {
    bytes32 private constant TOPIC = keccak256("facts");
    bytes32 private constant ACCEPT = keccak256("accept(bytes32,bytes32,address,address,bytes)");
    bytes32 private constant ADVANCE = keccak256("__lyquor_oracle_on_epoch_advance");
    bytes32 private constant INTERNAL_GROUP = keccak256("oracle::internal");

    address private immutable initializer = msg.sender;
    uint256 private immutable deploymentChainId = block.chainid;
    address public immutable ed25519Library;
    mapping(bytes32 => address) private bindings;
    struct SourceRoute {
        address lyquid;
        bytes32 bootstrapConfigHash;
        Oracle.OracleDest oracle;
    }
    mapping(bytes32 => SourceRoute) private routes;

    event Accepted(bytes32 indexed id, bytes32 payloadHash);

    constructor(address ed25519Library_) {
        require(ed25519Library_.code.length != 0, "Missing Ed25519 library");
        ed25519Library = ed25519Library_;
    }

    /// Authorize one Lyquid per source sequence backend and pin its staged initial committee.
    function registerSource(bytes32 sourceSequenceId, address lyquid, bytes32 configHash) external {
        require(msg.sender == initializer, "Unauthorized source registration");
        require(sourceSequenceId != bytes32(0) && lyquid != address(0), "Missing source");
        require(configHash != bytes32(0), "Empty bootstrap hash");
        SourceRoute storage route = routes[oracleKey(sourceSequenceId, TOPIC)];
        require(route.lyquid == address(0), "Source already registered");
        route.lyquid = lyquid;
        route.bootstrapConfigHash = configHash;
    }

    function sourceLyquid(bytes32 key) external view returns (address) {
        return routes[key].lyquid;
    }

    function bootstrapConfigHash(bytes32 key) external view returns (bytes32) {
        return routes[key].bootstrapConfigHash;
    }

    /// Mirror an identity proof from the source registry. A proof does not grant committee membership.
    function setEd25519Address(
        address signer, bytes32 nodeID, uint256 qx, uint256 qy, uint256 r, uint256 s, bytes calldata ecSig
    ) external {
        if (bindings[nodeID] == signer && signer != address(0)) return;
        require(bindings[nodeID] == address(0), "Identity already bound");
        require(Crypto.verifyAddressBinding(ed25519Library, signer, nodeID, [qx, qy], [r, s], ecSig), "Invalid binding");
        bindings[nodeID] = signer;
    }

    function getEd25519Address(bytes32 nodeID) external view returns (address) {
        return bindings[nodeID];
    }

    function getEpoch(bytes32 key) external view returns (uint32) {
        return routes[key].oracle.epoch;
    }

    function getConfigHash(bytes32 key) external view returns (bytes32) {
        return routes[key].oracle.configHash;
    }

    function getChangeCount(bytes32 key) external view returns (uint32) {
        return routes[key].oracle.changeCount;
    }

    function getConfig(bytes32 key) external view returns (OracleConfig memory) {
        return Oracle.getConfig(routes[key].oracle);
    }

    function signingDomain(bytes32 sourceSequenceId) public view returns (bytes32) {
        return keccak256(abi.encodePacked("lyquor_remote_evm_v1", sourceSequenceId, uint64(block.chainid)));
    }

    function oracleKey(bytes32 sourceSequenceId, bytes32 topic) public view returns (bytes32) {
        return keccak256(abi.encode(signingDomain(sourceSequenceId), topic));
    }

    /// Same submission ABI as the companion contract.
    function __lyquor_submit_certified_calls(CallParams[] calldata calls) external {
        for (uint256 i = 0; i < calls.length; i++) {
            CallParams memory params = calls[i];
            OracleCert memory cert;
            (params.input, cert) = abi.decode(params.input, (bytes, OracleCert));
            verifyAndAccept(cert, params);
        }
    }

    function verifyAndAccept(OracleCert memory cert, CallParams memory params) private {
        bytes32 group = keccak256(bytes(params.group));
        bytes32 method = keccak256(bytes(params.method));
        SourceRoute storage route = routes[keccak256(abi.encode(cert.header.seqId, cert.header.topic))];
        require(
            block.chainid == deploymentChainId && cert.header.topic == TOPIC && cert.header.target == address(this) &&
                route.lyquid != address(0) && params.caller == route.lyquid,
            "Wrong route"
        );
        require(group == cert.header.group, "Group mismatch");
        bool advance = params.origin == address(0) && params.abi_ == ABI.Lyquor && group == INTERNAL_GROUP && method == ADVANCE;
        Oracle.OracleDest storage state = route.oracle;
        if (state.epoch == 0) {
            require(advance && cert.header.configHash == route.bootstrapConfigHash, "Wrong bootstrap config");
        }
        Oracle.verify(state, cert, params, advance, cert.header.seqId, IBartender(address(this)));
        if (!advance) {
            require(group == TOPIC && method == ACCEPT, "Wrong application route");
            (bytes32 id,,,, bytes memory payload) = abi.decode(params.input, (bytes32, string, string, uint256, bytes));
            require(payload.length == 256, "Wrong payload size");
            emit Accepted(id, keccak256(payload));
        }
    }
}
