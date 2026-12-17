// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// The companion contract verifies NEAT certificates before forwarding here.
contract Sink {
    address public immutable owner = msg.sender;
    address public oracle;
    mapping(bytes32 => bytes32) public accepted;
    event Accepted(bytes32 indexed id, bytes32 payloadHash);

    function setOracle(address value) external {
        require(msg.sender == owner && oracle == address(0) && value != address(0), "invalid oracle");
        oracle = value;
    }

    function accept(bytes32 topic, bytes32 group, address, address, bytes calldata input) external {
        require(msg.sender == oracle, "not oracle");
        require(topic == keccak256("facts") && group == keccak256("facts"), "wrong topic");
        (bytes32 id,,,, bytes memory payload) = abi.decode(input, (bytes32, string, string, uint256, bytes));
        require(payload.length == 256, "wrong payload size");
        require(accepted[id] == bytes32(0), "duplicate id");
        bytes32 hash = keccak256(payload);
        accepted[id] = hash;
        emit Accepted(id, hash);
    }
}
