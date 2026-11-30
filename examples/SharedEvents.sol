// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

// Three contracts that declare one `Transfer` topic, each under its own parameter names,
// as tokens written by different authors do.

contract Coin {
    event Transfer(address indexed src, address indexed dst, uint256 wad);

    function move(address dst, uint256 wad) external {
        emit Transfer(msg.sender, dst, wad);
    }
}

contract Note {
    event Transfer(address indexed from, address indexed to, uint256 value);

    function move(address to, uint256 value) external {
        emit Transfer(msg.sender, to, value);
    }
}

contract Desk {
    event Transfer(address indexed sender, address indexed receiver, uint256 amount);

    Coin public coin;
    Note public note;

    constructor() {
        coin = new Coin();
        note = new Note();
    }

    // Each token emits its own `Transfer`, then `Note`'s code emits one as this contract,
    // then this contract emits its own.
    function settle(address receiver, uint256 amount) external {
        coin.move(receiver, amount);
        note.move(receiver, amount);
        (bool ok, ) = address(note).delegatecall(abi.encodeCall(Note.move, (receiver, amount)));
        require(ok, "delegated move failed");
        emit Transfer(msg.sender, receiver, amount);
    }
}
