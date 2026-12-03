# A UTF-8 comment: π.
import increment

counter: uint256

@deploy
def __init__():
    self.counter = 41

@external
def next_value() -> uint256:
    return increment.add_one(self.counter)
