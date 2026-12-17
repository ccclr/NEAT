// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

contract Source {
    event Message(bytes32 indexed id, bytes payload);
    mapping(bytes32 => bool) public sent;

    function send(bytes32 id, bytes calldata payload) external {
        require(!sent[id], "duplicate id");
        require(payload.length == 256, "payload must be 256 bytes");
        sent[id] = true;
        emit Message(id, payload);
    }
}
