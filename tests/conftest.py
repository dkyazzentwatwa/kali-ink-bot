"""
Kali Ink Bot - Test Fixtures

Shared pytest fixtures for the test suite.
"""

import tempfile

import pytest


@pytest.fixture
def temp_data_dir():
    """Create a temporary directory for test data."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir


@pytest.fixture
def personality():
    """Create a test Personality instance."""
    from core.personality import Personality, PersonalityTraits
    traits = PersonalityTraits(
        curiosity=0.7,
        cheerfulness=0.6,
        verbosity=0.5,
        playfulness=0.6,
        empathy=0.7,
        independence=0.4,
    )
    return Personality(name="TestInkling", traits=traits)


@pytest.fixture
def rate_limiter(temp_data_dir):
    """Create a RateLimiter instance for testing."""
    from core.rate_limiter import RateLimiter
    return RateLimiter(data_dir=temp_data_dir)
