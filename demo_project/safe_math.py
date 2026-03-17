# demo_project/safe_math.py – Safe utility functions
"""Simple math utilities – no security issues."""

import math


def add(a: float, b: float) -> float:
    """Return the sum of a and b."""
    return a + b


def circle_area(radius: float) -> float:
    """Compute the area of a circle."""
    return math.pi * radius ** 2


def fibonacci(n: int) -> list:
    """Return the first n Fibonacci numbers."""
    seq = []
    a, b = 0, 1
    for _ in range(n):
        seq.append(a)
        a, b = b, a + b
    return seq


if __name__ == "__main__":
    print(f"add(2, 3) = {add(2, 3)}")
    print(f"circle_area(5) = {circle_area(5):.2f}")
    print(f"fibonacci(10) = {fibonacci(10)}")
