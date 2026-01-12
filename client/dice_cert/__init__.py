"""
DICE certificate and device identity module.
Provides device identity, attestation, and application root key derivation based on DICE principles.
"""

from .dice_cert import DiceCert

__all__ = ['DiceCert']