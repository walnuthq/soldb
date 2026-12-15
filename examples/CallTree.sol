// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A price feed that reverts with a custom error when its answer is too old.
contract Feed {
    error Stale(uint256 age);

    function latest(uint256 age) external pure returns (uint256) {
        if (age > 10) revert Stale(age);
        return 2;
    }
}

/// Asks the feed it creates: an external call made from inside an external call.
contract Oracle {
    Feed public immutable feed;

    constructor() {
        feed = new Feed();
    }

    function price(uint256 age) external view returns (uint256) {
        return feed.latest(age) * 3;
    }
}

/// Bookkeeping a vault runs with `delegatecall`, so it writes the vault's storage and
/// its event is the vault's.
contract Accounting {
    event Booked(address indexed who, uint256 shares);

    uint256 public total;

    function book(uint256 shares) external returns (uint256) {
        total += shares;
        emit Booked(msg.sender, shares);
        return total;
    }
}

/// One deposit makes every kind of call: a call that calls on, an internal function, a
/// `delegatecall`, and a call to an account without code.
contract Vault {
    uint256 public total;
    Oracle public immutable oracle;
    Accounting public immutable accounting;

    constructor() {
        oracle = new Oracle();
        accounting = new Accounting();
    }

    function deposit(uint256 amount, uint256 age) external returns (uint256 shares) {
        uint256 price = oracle.price(age);
        shares = _shares(amount, price);
        (bool booked, ) = address(accounting).delegatecall(
            abi.encodeCall(Accounting.book, (shares))
        );
        require(booked, "booking failed");
        (bool notified, ) = address(0xdEaD).call("");
        require(notified, "notify failed");
    }

    function _shares(uint256 amount, uint256 price) internal pure returns (uint256) {
        return amount / price;
    }
}
