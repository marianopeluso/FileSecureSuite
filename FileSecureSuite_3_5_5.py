#!/usr/bin/env python3
"""File Secure Suite graphical application - FSS3 generation.

Encrypts text and files with a password (Argon2id + AES-256-GCM) or with
keys (hybrid X25519 + ML-KEM-1024, the NIST FIPS 203 post-quantum KEM), in
FSS3 containers. All cryptography is done by the FSS3 engine
fss_core_2_3_0.py (required). fss_core_1_1_1.py is optional and is used only
to open old FSS1/FSS2 files (read-only): without it the program works and
says so in red. Protected file handling is part of this program. The
engines are loaded only from this program's folder.
Requires PySide6 and
cryptography with ML-KEM support; the three files must sit in the same
folder. The optional icons folder holds the icons of the program and, in
Windows, of its files. The QR generator is embedded. Generated data is stored in
the FSS_Data folder beside the application.
"""

from __future__ import annotations

APP_VERSION = "3.5.5"

import os
import sys
import secrets
import hashlib
import datetime
import base64
import time
import struct
import zlib
import stat
import collections, itertools, re
import json
import unicodedata
import platform
import importlib.util
from pathlib import Path
from collections.abc import Sequence
from typing import Optional, Union


def _leave_console() -> bool:
    """A script started in Windows has a console window. Start the program again without
    it, before anything else is loaded. Startup errors are shown in a window."""
    if sys.platform != 'win32' or getattr(sys, 'frozen', False):
        return False
    try:
        import ctypes
        import subprocess
        kernel = ctypes.WinDLL('kernel32')
        if not kernel.GetConsoleProcessList((ctypes.c_uint32 * 1)(), 1):
            return False                        # already without a console
        windowless = os.path.join(os.path.dirname(sys.executable), 'pythonw.exe')
        if not os.path.isfile(windowless):
            kernel.FreeConsole()
            return False
        subprocess.Popen([windowless, os.path.abspath(__file__), *sys.argv[1:]],
                         creationflags=0x00000008, close_fds=True)     # DETACHED_PROCESS
        return True
    except (OSError, AttributeError):
        return False


if __name__ == '__main__' and _leave_console():
    sys.exit(0)

# 
# QR Code generator library (Python)
# 
# Copyright (c) Project Nayuki. (MIT License)
# https://www.nayuki.io/page/qr-code-generator-library
# 
# Permission is hereby granted, free of charge, to any person obtaining a copy of
# this software and associated documentation files (the "Software"), to deal in
# the Software without restriction, including without limitation the rights to
# use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
# the Software, and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
# - The above copyright notice and this permission notice shall be included in
#   all copies or substantial portions of the Software.
# - The Software is provided "as is", without warranty of any kind, express or
#   implied, including but not limited to the warranties of merchantability,
#   fitness for a particular purpose and noninfringement. In no event shall the
#   authors or copyright holders be liable for any claim, damages or other
#   liability, whether in an action of contract, tort or otherwise, arising from,
#   out of or in connection with the Software or the use or other dealings in the
#   Software.
# 


# ---- QR Code symbol class ----

class QrCode:
	"""A QR Code symbol (ISO/IEC 18004 Model 2), covering versions 1-40, all 4 error
	correction levels, and the numeric/alphanumeric/byte encoding modes. FSS only ever
	calls QrCode.encode_text() (to render the public-key export QR); encode_segments()
	and the constructor below are the encoding/drawing machinery that call needs."""
	
	# ---- Static factory function ----
	
	@staticmethod
	def encode_text(text: str, ecl: QrCode.Ecc) -> QrCode:
		"""Returns a QR Code representing the given Unicode text string at the given
		error correction level. The smallest possible QR Code version is automatically
		chosen for the output. The ECC level of the result may be higher than the ecl
		argument if it can be done without increasing the version."""
		segs: list[QrSegment] = QrSegment.make_segments(text)
		return QrCode.encode_segments(segs, ecl)
	
	
	@staticmethod
	def encode_segments(segs: Sequence[QrSegment], ecl: QrCode.Ecc, minversion: int = 1, maxversion: int = 40, mask: int = -1, boostecl: bool = True) -> QrCode:
		"""Returns a QR Code representing the given segments with the given encoding parameters.
		The smallest possible QR Code version within the given range is automatically
		chosen for the output. Iff boostecl is true, then the ECC level of the result
		may be higher than the ecl argument if it can be done without increasing the
		version. The mask number is either between 0 to 7 (inclusive) to force that
		mask, or -1 to automatically choose an appropriate mask (which may be slow)."""
		
		if not (QrCode.MIN_VERSION <= minversion <= maxversion <= QrCode.MAX_VERSION) or not (-1 <= mask <= 7):
			raise ValueError("Invalid value")
		
		# Find the minimal version number to use
		for version in range(minversion, maxversion + 1):
			datacapacitybits: int = QrCode._get_num_data_codewords(version, ecl) * 8  # Number of data bits available
			datausedbits: Optional[int] = QrSegment.get_total_bits(segs, version)
			if (datausedbits is not None) and (datausedbits <= datacapacitybits):
				break  # This version number is found to be suitable
			if version >= maxversion:  # All versions in the range could not fit the given data
				msg: str = "Segment too long"
				if datausedbits is not None:
					msg = f"Data length = {datausedbits} bits, Max capacity = {datacapacitybits} bits"
				raise DataTooLongError(msg)
		assert datausedbits is not None
		
		# Increase the error correction level while the data still fits in the current version number
		for newecl in (QrCode.Ecc.MEDIUM, QrCode.Ecc.QUARTILE, QrCode.Ecc.HIGH):  # From low to high
			if boostecl and (datausedbits <= QrCode._get_num_data_codewords(version, newecl) * 8):
				ecl = newecl
		
		# Concatenate all segments to create the data bit string
		bb = _BitBuffer()
		for seg in segs:
			bb.append_bits(seg.get_mode().get_mode_bits(), 4)
			bb.append_bits(seg.get_num_chars(), seg.get_mode().num_char_count_bits(version))
			bb.extend(seg._bitdata)
		assert len(bb) == datausedbits
		
		# Add terminator and pad up to a byte if applicable
		datacapacitybits = QrCode._get_num_data_codewords(version, ecl) * 8
		assert len(bb) <= datacapacitybits
		bb.append_bits(0, min(4, datacapacitybits - len(bb)))
		bb.append_bits(0, -len(bb) % 8)  # Note: Python's modulo on negative numbers behaves better than C family languages
		assert len(bb) % 8 == 0
		
		# Pad with alternating bytes until data capacity is reached
		for padbyte in itertools.cycle((0xEC, 0x11)):
			if len(bb) >= datacapacitybits:
				break
			bb.append_bits(padbyte, 8)
		
		# Pack bits into bytes in big endian
		datacodewords = bytearray([0] * (len(bb) // 8))
		for (i, bit) in enumerate(bb):
			datacodewords[i >> 3] |= bit << (7 - (i & 7))
		
		# Create the QR Code object
		return QrCode(version, ecl, datacodewords, mask)
	
	
	# ---- Private fields ----
	
	# The version number of this QR Code, which is between 1 and 40 (inclusive).
	# This determines the size of this barcode.
	_version: int
	
	# The width and height of this QR Code, measured in modules, between
	# 21 and 177 (inclusive). This is equal to version * 4 + 17.
	_size: int
	
	# The error correction level used in this QR Code.
	_errcorlvl: QrCode.Ecc
	
	# The index of the mask pattern used in this QR Code, which is between 0 and 7 (inclusive).
	# Even if a QR Code is created with automatic masking requested (mask = -1),
	# the resulting object still has a mask value between 0 and 7.
	_mask: int
	
	# The modules of this QR Code (False = light, True = dark).
	# Immutable after constructor finishes. Accessed through get_module().
	_modules: list[list[bool]]
	
	# Indicates function modules that are not subjected to masking. Discarded when constructor finishes.
	_isfunction: list[list[bool]]
	
	
	# ---- Constructor (low level) ----
	
	def __init__(self, version: int, errcorlvl: QrCode.Ecc, datacodewords: Union[bytes,Sequence[int]], msk: int) -> None:
		"""Creates a new QR Code with the given version number,
		error correction level, data codeword bytes, and mask number.
		This is a low-level API that most users should not use directly.
		A mid-level API is the encode_segments() function."""
		
		# Check scalar arguments and set fields
		if not (QrCode.MIN_VERSION <= version <= QrCode.MAX_VERSION):
			raise ValueError("Version value out of range")
		if not (-1 <= msk <= 7):
			raise ValueError("Mask value out of range")
		
		self._version = version
		self._size = version * 4 + 17
		self._errcorlvl = errcorlvl
		
		# Initialize both grids to be size*size arrays of Boolean false
		self._modules    = [[False] * self._size for _ in range(self._size)]  # Initially all light
		self._isfunction = [[False] * self._size for _ in range(self._size)]
		
		# Compute ECC, draw modules
		self._draw_function_patterns()
		allcodewords: bytes = self._add_ecc_and_interleave(bytearray(datacodewords))
		self._draw_codewords(allcodewords)
		
		# Do masking
		if msk == -1:  # Automatically choose best mask
			minpenalty: int = 1 << 32
			for i in range(8):
				self._apply_mask(i)
				self._draw_format_bits(i)
				penalty = self._get_penalty_score()
				if penalty < minpenalty:
					msk = i
					minpenalty = penalty
				self._apply_mask(i)  # Undoes the mask due to XOR
		assert 0 <= msk <= 7
		self._mask = msk
		self._apply_mask(msk)  # Apply the final choice of mask
		self._draw_format_bits(msk)  # Overwrite old format bits
		
		del self._isfunction
	
	
	# ---- Accessor methods ----
	
	def get_version(self) -> int:
		"""Returns this QR Code's version number, in the range [1, 40]."""
		return self._version
	
	def get_size(self) -> int:
		"""Returns this QR Code's size, in the range [21, 177]."""
		return self._size
	
	def get_error_correction_level(self) -> QrCode.Ecc:
		"""Returns this QR Code's error correction level."""
		return self._errcorlvl
	
	def get_mask(self) -> int:
		"""Returns this QR Code's mask, in the range [0, 7]."""
		return self._mask
	
	def get_module(self, x: int, y: int) -> bool:
		"""Returns the color of the module (pixel) at the given coordinates, which is False
		for light or True for dark. The top left corner has the coordinates (x=0, y=0).
		If the given coordinates are out of bounds, then False (light) is returned."""
		return (0 <= x < self._size) and (0 <= y < self._size) and self._modules[y][x]
	
	
	# ---- Private helper methods for constructor: Drawing function modules ----
	
	def _draw_function_patterns(self) -> None:
		"""Reads this object's version field, and draws and marks all function modules."""
		# Draw horizontal and vertical timing patterns
		for i in range(self._size):
			self._set_function_module(6, i, i % 2 == 0)
			self._set_function_module(i, 6, i % 2 == 0)
		
		# Draw 3 finder patterns (all corners except bottom right; overwrites some timing modules)
		self._draw_finder_pattern(3, 3)
		self._draw_finder_pattern(self._size - 4, 3)
		self._draw_finder_pattern(3, self._size - 4)
		
		# Draw numerous alignment patterns
		alignpatpos: list[int] = self._get_alignment_pattern_positions()
		numalign: int = len(alignpatpos)
		skips: Sequence[tuple[int,int]] = ((0, 0), (0, numalign - 1), (numalign - 1, 0))
		for i in range(numalign):
			for j in range(numalign):
				if (i, j) not in skips:  # Don't draw on the three finder corners
					self._draw_alignment_pattern(alignpatpos[i], alignpatpos[j])
		
		# Draw configuration data
		self._draw_format_bits(0)  # Dummy mask value; overwritten later in the constructor
		self._draw_version()
	
	
	def _draw_format_bits(self, mask: int) -> None:
		"""Draws two copies of the format bits (with its own error correction code)
		based on the given mask and this object's error correction level field."""
		# Calculate error correction code and pack bits
		data: int = self._errcorlvl.formatbits << 3 | mask  # errCorrLvl is uint2, mask is uint3
		rem: int = data
		for _ in range(10):
			rem = (rem << 1) ^ ((rem >> 9) * 0x537)
		bits: int = (data << 10 | rem) ^ 0x5412  # uint15
		assert bits >> 15 == 0
		
		# Draw first copy
		for i in range(0, 6):
			self._set_function_module(8, i, _get_bit(bits, i))
		self._set_function_module(8, 7, _get_bit(bits, 6))
		self._set_function_module(8, 8, _get_bit(bits, 7))
		self._set_function_module(7, 8, _get_bit(bits, 8))
		for i in range(9, 15):
			self._set_function_module(14 - i, 8, _get_bit(bits, i))
		
		# Draw second copy
		for i in range(0, 8):
			self._set_function_module(self._size - 1 - i, 8, _get_bit(bits, i))
		for i in range(8, 15):
			self._set_function_module(8, self._size - 15 + i, _get_bit(bits, i))
		self._set_function_module(8, self._size - 8, True)  # Always dark
	
	
	def _draw_version(self) -> None:
		"""Draws two copies of the version bits (with its own error correction code),
		based on this object's version field, iff 7 <= version <= 40."""
		if self._version < 7:
			return
		
		# Calculate error correction code and pack bits
		rem: int = self._version  # version is uint6, in the range [7, 40]
		for _ in range(12):
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		bits: int = self._version << 12 | rem  # uint18
		assert bits >> 18 == 0
		
		# Draw two copies
		for i in range(18):
			bit: bool = _get_bit(bits, i)
			a: int = self._size - 11 + i % 3
			b: int = i // 3
			self._set_function_module(a, b, bit)
			self._set_function_module(b, a, bit)
	
	
	def _draw_finder_pattern(self, x: int, y: int) -> None:
		"""Draws a 9*9 finder pattern including the border separator,
		with the center module at (x, y). Modules can be out of bounds."""
		for dy in range(-4, 5):
			for dx in range(-4, 5):
				xx, yy = x + dx, y + dy
				if (0 <= xx < self._size) and (0 <= yy < self._size):
					# Chebyshev/infinity norm
					self._set_function_module(xx, yy, max(abs(dx), abs(dy)) not in (2, 4))
	
	
	def _draw_alignment_pattern(self, x: int, y: int) -> None:
		"""Draws a 5*5 alignment pattern, with the center module
		at (x, y). All modules must be in bounds."""
		for dy in range(-2, 3):
			for dx in range(-2, 3):
				self._set_function_module(x + dx, y + dy, max(abs(dx), abs(dy)) != 1)
	
	
	def _set_function_module(self, x: int, y: int, isdark: bool) -> None:
		"""Sets the color of a module and marks it as a function module.
		Only used by the constructor. Coordinates must be in bounds."""
		assert type(isdark) is bool
		self._modules[y][x] = isdark
		self._isfunction[y][x] = True
	
	
	# ---- Private helper methods for constructor: Codewords and masking ----
	
	def _add_ecc_and_interleave(self, data: bytearray) -> bytes:
		"""Returns a new byte string representing the given data with the appropriate error correction
		codewords appended to it, based on this object's version and error correction level."""
		version: int = self._version
		assert len(data) == QrCode._get_num_data_codewords(version, self._errcorlvl)
		
		# Calculate parameter numbers
		numblocks: int = QrCode._NUM_ERROR_CORRECTION_BLOCKS[self._errcorlvl.ordinal][version]
		blockecclen: int = QrCode._ECC_CODEWORDS_PER_BLOCK  [self._errcorlvl.ordinal][version]
		rawcodewords: int = QrCode._get_num_raw_data_modules(version) // 8
		numshortblocks: int = numblocks - rawcodewords % numblocks
		shortblocklen: int = rawcodewords // numblocks
		
		# Split data into blocks and append ECC to each block
		blocks: list[bytes] = []
		rsdiv: bytes = QrCode._reed_solomon_compute_divisor(blockecclen)
		k: int = 0
		for i in range(numblocks):
			dat: bytearray = data[k : k + shortblocklen - blockecclen + (0 if i < numshortblocks else 1)]
			k += len(dat)
			ecc: bytes = QrCode._reed_solomon_compute_remainder(dat, rsdiv)
			if i < numshortblocks:
				dat.append(0)
			blocks.append(dat + ecc)
		assert k == len(data)
		
		# Interleave (not concatenate) the bytes from every block into a single sequence
		result = bytearray()
		for i in range(len(blocks[0])):
			for (j, blk) in enumerate(blocks):
				# Skip the padding byte in short blocks
				if (i != shortblocklen - blockecclen) or (j >= numshortblocks):
					result.append(blk[i])
		assert len(result) == rawcodewords
		return result
	
	
	def _draw_codewords(self, data: bytes) -> None:
		"""Draws the given sequence of 8-bit codewords (data and error correction) onto the entire
		data area of this QR Code. Function modules need to be marked off before this is called."""
		assert len(data) == QrCode._get_num_raw_data_modules(self._version) // 8
		
		i: int = 0  # Bit index into the data
		# Do the funny zigzag scan
		for right in range(self._size - 1, 0, -2):  # Index of right column in each column pair
			if right <= 6:
				right -= 1
			for vert in range(self._size):  # Vertical counter
				for j in range(2):
					x: int = right - j  # Actual x coordinate
					upward: bool = (right + 1) & 2 == 0
					y: int = (self._size - 1 - vert) if upward else vert  # Actual y coordinate
					if (not self._isfunction[y][x]) and (i < len(data) * 8):
						self._modules[y][x] = _get_bit(data[i >> 3], 7 - (i & 7))
						i += 1
					# If this QR Code has any remainder bits (0 to 7), they were assigned as
					# 0/false/light by the constructor and are left unchanged by this method
		assert i == len(data) * 8
	
	
	def _apply_mask(self, mask: int) -> None:
		"""XORs the codeword modules in this QR Code with the given mask pattern.
		The function modules must be marked and the codeword bits must be drawn
		before masking. Due to the arithmetic of XOR, calling _apply_mask() with
		the same mask value a second time will undo the mask. A final well-formed
		QR Code needs exactly one (not zero, two, etc.) mask applied."""
		if not (0 <= mask <= 7):
			raise ValueError("Mask value out of range")
		masker: collections.abc.Callable[[int,int],int] = QrCode._MASK_PATTERNS[mask]
		for y in range(self._size):
			for x in range(self._size):
				self._modules[y][x] ^= (masker(x, y) == 0) and (not self._isfunction[y][x])
	
	
	def _get_penalty_score(self) -> int:
		"""Calculates and returns the penalty score based on state of this QR Code's current modules.
		This is used by the automatic mask choice algorithm to find the mask pattern that yields the lowest score."""
		result: int = 0
		size: int = self._size
		modules: list[list[bool]] = self._modules
		
		# Adjacent modules in row having same color, and finder-like patterns
		for y in range(size):
			runcolor: bool = False
			runx: int = 0
			runhistory = collections.deque([0] * 7, 7)
			for x in range(size):
				if modules[y][x] == runcolor:
					runx += 1
					if runx == 5:
						result += QrCode._PENALTY_N1
					elif runx > 5:
						result += 1
				else:
					self._finder_penalty_add_history(runx, runhistory)
					if not runcolor:
						result += self._finder_penalty_count_patterns(runhistory) * QrCode._PENALTY_N3
					runcolor = modules[y][x]
					runx = 1
			result += self._finder_penalty_terminate_and_count(runcolor, runx, runhistory) * QrCode._PENALTY_N3
		# Adjacent modules in column having same color, and finder-like patterns
		for x in range(size):
			runcolor = False
			runy: int = 0
			runhistory = collections.deque([0] * 7, 7)
			for y in range(size):
				if modules[y][x] == runcolor:
					runy += 1
					if runy == 5:
						result += QrCode._PENALTY_N1
					elif runy > 5:
						result += 1
				else:
					self._finder_penalty_add_history(runy, runhistory)
					if not runcolor:
						result += self._finder_penalty_count_patterns(runhistory) * QrCode._PENALTY_N3
					runcolor = modules[y][x]
					runy = 1
			result += self._finder_penalty_terminate_and_count(runcolor, runy, runhistory) * QrCode._PENALTY_N3
		
		# 2*2 blocks of modules having same color
		for y in range(size - 1):
			for x in range(size - 1):
				if modules[y][x] == modules[y][x + 1] == modules[y + 1][x] == modules[y + 1][x + 1]:
					result += QrCode._PENALTY_N2
		
		# Balance of dark and light modules
		dark: int = sum((1 if cell else 0) for row in modules for cell in row)
		total: int = size**2  # Note that size is odd, so dark/total != 1/2
		# Compute the smallest integer k >= 0 such that (45-5k)% <= dark/total <= (55+5k)%
		k: int = (abs(dark * 20 - total * 10) + total - 1) // total - 1
		assert 0 <= k <= 9
		result += k * QrCode._PENALTY_N4
		assert 0 <= result <= 2568888  # Non-tight upper bound based on default values of PENALTY_N1, ..., N4
		return result
	
	
	# ---- Private helper functions ----
	
	def _get_alignment_pattern_positions(self) -> list[int]:
		"""Returns an ascending list of positions of alignment patterns for this version number.
		Each position is in the range [0,177), and are used on both the x and y axes.
		This could be implemented as lookup table of 40 variable-length lists of integers."""
		if self._version == 1:
			return []
		else:
			numalign: int = self._version // 7 + 2
			step: int = (self._version * 8 + numalign * 3 + 5) // (numalign * 4 - 4) * 2
			result: list[int] = [(self._size - 7 - i * step) for i in range(numalign - 1)] + [6]
			return list(reversed(result))
	
	
	@staticmethod
	def _get_num_raw_data_modules(ver: int) -> int:
		"""Returns the number of data bits that can be stored in a QR Code of the given version number, after
		all function modules are excluded. This includes remainder bits, so it might not be a multiple of 8.
		The result is in the range [208, 29648]. This could be implemented as a 40-entry lookup table."""
		if not (QrCode.MIN_VERSION <= ver <= QrCode.MAX_VERSION):
			raise ValueError("Version number out of range")
		result: int = (16 * ver + 128) * ver + 64
		if ver >= 2:
			numalign: int = ver // 7 + 2
			result -= (25 * numalign - 10) * numalign - 55
			if ver >= 7:
				result -= 36
		assert 208 <= result <= 29648
		return result
	
	
	@staticmethod
	def _get_num_data_codewords(ver: int, ecl: QrCode.Ecc) -> int:
		"""Returns the number of 8-bit data (i.e. not error correction) codewords contained in any
		QR Code of the given version number and error correction level, with remainder bits discarded.
		This stateless pure function could be implemented as a (40*4)-cell lookup table."""
		return QrCode._get_num_raw_data_modules(ver) // 8 \
			- QrCode._ECC_CODEWORDS_PER_BLOCK    [ecl.ordinal][ver] \
			* QrCode._NUM_ERROR_CORRECTION_BLOCKS[ecl.ordinal][ver]
	
	
	@staticmethod
	def _reed_solomon_compute_divisor(degree: int) -> bytes:
		"""Returns a Reed-Solomon ECC generator polynomial for the given degree. This could be
		implemented as a lookup table over all possible parameter values, instead of as an algorithm."""
		if not (1 <= degree <= 255):
			raise ValueError("Degree out of range")
		# Polynomial coefficients are stored from highest to lowest power, excluding the leading term which is always 1.
		# For example the polynomial x^3 + 255x^2 + 8x + 93 is stored as the uint8 array [255, 8, 93].
		result = bytearray([0] * (degree - 1) + [1])  # Start off with the monomial x^0
		
		# Compute the product polynomial (x - r^0) * (x - r^1) * (x - r^2) * ... * (x - r^{degree-1}),
		# and drop the highest monomial term which is always 1x^degree.
		# Note that r = 0x02, which is a generator element of this field GF(2^8/0x11D).
		root: int = 1
		for _ in range(degree):  # Unused variable i
			# Multiply the current product by (x - r^i)
			for j in range(degree):
				result[j] = QrCode._reed_solomon_multiply(result[j], root)
				if j + 1 < degree:
					result[j] ^= result[j + 1]
			root = QrCode._reed_solomon_multiply(root, 0x02)
		return result
	
	
	@staticmethod
	def _reed_solomon_compute_remainder(data: bytes, divisor: bytes) -> bytes:
		"""Returns the Reed-Solomon error correction codeword for the given data and divisor polynomials."""
		result = bytearray([0] * len(divisor))
		for b in data:  # Polynomial division
			factor: int = b ^ result.pop(0)
			result.append(0)
			for (i, coef) in enumerate(divisor):
				result[i] ^= QrCode._reed_solomon_multiply(coef, factor)
		return result
	
	
	@staticmethod
	def _reed_solomon_multiply(x: int, y: int) -> int:
		"""Returns the product of the two given field elements modulo GF(2^8/0x11D). The arguments and result
		are unsigned 8-bit integers. This could be implemented as a lookup table of 256*256 entries of uint8."""
		if (x >> 8 != 0) or (y >> 8 != 0):
			raise ValueError("Byte out of range")
		# Russian peasant multiplication
		z: int = 0
		for i in reversed(range(8)):
			z = (z << 1) ^ ((z >> 7) * 0x11D)
			z ^= ((y >> i) & 1) * x
		assert z >> 8 == 0
		return z
	
	
	def _finder_penalty_count_patterns(self, runhistory: collections.deque[int]) -> int:
		"""Can only be called immediately after a light run is added, and
		returns either 0, 1, or 2. A helper function for _get_penalty_score()."""
		n: int = runhistory[1]
		assert n <= self._size * 3
		core: bool = n > 0 and (runhistory[2] == runhistory[4] == runhistory[5] == n) and runhistory[3] == n * 3
		return (1 if (core and runhistory[0] >= n * 4 and runhistory[6] >= n) else 0) \
		     + (1 if (core and runhistory[6] >= n * 4 and runhistory[0] >= n) else 0)
	
	
	def _finder_penalty_terminate_and_count(self, currentruncolor: bool, currentrunlength: int, runhistory: collections.deque[int]) -> int:
		"""Must be called at the end of a line (row or column) of modules. A helper function for _get_penalty_score()."""
		if currentruncolor:  # Terminate dark run
			self._finder_penalty_add_history(currentrunlength, runhistory)
			currentrunlength = 0
		currentrunlength += self._size  # Add light border to final run
		self._finder_penalty_add_history(currentrunlength, runhistory)
		return self._finder_penalty_count_patterns(runhistory)
	
	
	def _finder_penalty_add_history(self, currentrunlength: int, runhistory: collections.deque[int]) -> None:
		if runhistory[0] == 0:
			currentrunlength += self._size  # Add light border to initial run
		runhistory.appendleft(currentrunlength)
	
	
	# ---- Constants and tables ----
	
	MIN_VERSION: int =  1  # The minimum version number supported in the QR Code Model 2 standard
	MAX_VERSION: int = 40  # The maximum version number supported in the QR Code Model 2 standard
	
	# For use in _get_penalty_score(), when evaluating which mask is best.
	_PENALTY_N1: int =  3
	_PENALTY_N2: int =  3
	_PENALTY_N3: int = 40
	_PENALTY_N4: int = 10
	
	_ECC_CODEWORDS_PER_BLOCK: Sequence[Sequence[int]] = (
		# Version: (note that index 0 is for padding, and is set to an illegal value)
		# 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40    Error correction level
		(-1,  7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),  # Low
		(-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),  # Medium
		(-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),  # Quartile
		(-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30))  # High
	
	_NUM_ERROR_CORRECTION_BLOCKS: Sequence[Sequence[int]] = (
		# Version: (note that index 0 is for padding, and is set to an illegal value)
		# 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40    Error correction level
		(-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4,  4,  4,  4,  4,  6,  6,  6,  6,  7,  8,  8,  9,  9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25),  # Low
		(-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5,  5,  8,  9,  9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49),  # Medium
		(-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8,  8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68),  # Quartile
		(-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81))  # High
	
	_MASK_PATTERNS: Sequence[collections.abc.Callable[[int,int],int]] = (
		(lambda x, y:  (x + y) % 2                  ),
		(lambda x, y:  y % 2                        ),
		(lambda x, y:  x % 3                        ),
		(lambda x, y:  (x + y) % 3                  ),
		(lambda x, y:  (x // 3 + y // 2) % 2        ),
		(lambda x, y:  x * y % 2 + x * y % 3        ),
		(lambda x, y:  (x * y % 2 + x * y % 3) % 2  ),
		(lambda x, y:  ((x + y) % 2 + x * y % 3) % 2),
	)
	
	
	# ---- Public helper enumeration ----
	
	class Ecc:
		ordinal: int  # (Public) In the range 0 to 3 (unsigned 2-bit integer)
		formatbits: int  # (Package-private) In the range 0 to 3 (unsigned 2-bit integer)
		
		"""The error correction level in a QR Code symbol. Immutable."""
		# Private constructor
		def __init__(self, i: int, fb: int) -> None:
			self.ordinal = i
			self.formatbits = fb
		
		# Placeholders
		LOW     : QrCode.Ecc
		MEDIUM  : QrCode.Ecc
		QUARTILE: QrCode.Ecc
		HIGH    : QrCode.Ecc
	
	# Public constants. Create them outside the class.
	Ecc.LOW      = Ecc(0, 1)  # The QR Code can tolerate about  7% erroneous codewords
	Ecc.MEDIUM   = Ecc(1, 0)  # The QR Code can tolerate about 15% erroneous codewords
	Ecc.QUARTILE = Ecc(2, 3)  # The QR Code can tolerate about 25% erroneous codewords
	Ecc.HIGH     = Ecc(3, 2)  # The QR Code can tolerate about 30% erroneous codewords



# ---- Data segment class ----

class QrSegment:
	"""A segment of character/binary/control data in a QR Code symbol.
	Instances of this class are immutable.
	The mid-level way to create a segment is to take the payload data
	and call a static factory function such as QrSegment.make_numeric().
	The low-level way to create a segment is to custom-make the bit buffer
	and call the QrSegment() constructor with appropriate values.
	This segment class imposes no length restrictions, but QR Codes have restrictions.
	Even in the most favorable conditions, a QR Code can only hold 7089 characters of data.
	Any segment longer than this is meaningless for the purpose of generating QR Codes."""
	
	# ---- Static factory functions (mid level) ----
	
	@staticmethod
	def make_bytes(data: Union[bytes,Sequence[int]]) -> QrSegment:
		"""Returns a segment representing the given binary data encoded in byte mode.
		All input byte lists are acceptable. Any text string can be converted to
		UTF-8 bytes (s.encode("UTF-8")) and encoded as a byte mode segment."""
		bb = _BitBuffer()
		for b in data:
			bb.append_bits(b, 8)
		return QrSegment(QrSegment.Mode.BYTE, len(data), bb)
	
	
	@staticmethod
	def make_numeric(digits: str) -> QrSegment:
		"""Returns a segment representing the given string of decimal digits encoded in numeric mode."""
		if not QrSegment.is_numeric(digits):
			raise ValueError("String contains non-numeric characters")
		bb = _BitBuffer()
		i: int = 0
		while i < len(digits):  # Consume up to 3 digits per iteration
			n: int = min(len(digits) - i, 3)
			bb.append_bits(int(digits[i : i + n]), n * 3 + 1)
			i += n
		return QrSegment(QrSegment.Mode.NUMERIC, len(digits), bb)
	
	
	@staticmethod
	def make_alphanumeric(text: str) -> QrSegment:
		"""Returns a segment representing the given text string encoded in alphanumeric mode.
		The characters allowed are: 0 to 9, A to Z (uppercase only), space,
		dollar, percent, asterisk, plus, hyphen, period, slash, colon."""
		if not QrSegment.is_alphanumeric(text):
			raise ValueError("String contains unencodable characters in alphanumeric mode")
		bb = _BitBuffer()
		for i in range(0, len(text) - 1, 2):  # Process groups of 2
			temp: int = QrSegment._ALPHANUMERIC_ENCODING_TABLE[text[i]] * 45
			temp += QrSegment._ALPHANUMERIC_ENCODING_TABLE[text[i + 1]]
			bb.append_bits(temp, 11)
		if len(text) % 2 > 0:  # 1 character remaining
			bb.append_bits(QrSegment._ALPHANUMERIC_ENCODING_TABLE[text[-1]], 6)
		return QrSegment(QrSegment.Mode.ALPHANUMERIC, len(text), bb)
	
	
	@staticmethod
	def make_segments(text: str) -> list[QrSegment]:
		"""Returns a new mutable list of zero or more segments to represent the given Unicode text string.
		The result may use various segment modes and switch modes to optimize the length of the bit stream."""
		
		# Select the most efficient segment encoding automatically
		if text == "":
			return []
		elif QrSegment.is_numeric(text):
			return [QrSegment.make_numeric(text)]
		elif QrSegment.is_alphanumeric(text):
			return [QrSegment.make_alphanumeric(text)]
		else:
			return [QrSegment.make_bytes(text.encode("UTF-8"))]
	
	
	# Tests whether the given string can be encoded as a segment in numeric mode.
	# A string is encodable iff each character is in the range 0 to 9.
	@staticmethod
	def is_numeric(text: str) -> bool:
		return QrSegment._NUMERIC_REGEX.fullmatch(text) is not None
	
	
	# Tests whether the given string can be encoded as a segment in alphanumeric mode.
	# A string is encodable iff each character is in the following set: 0 to 9, A to Z
	# (uppercase only), space, dollar, percent, asterisk, plus, hyphen, period, slash, colon.
	@staticmethod
	def is_alphanumeric(text: str) -> bool:
		return QrSegment._ALPHANUMERIC_REGEX.fullmatch(text) is not None
	
	
	# ---- Private fields ----
	
	# The mode indicator of this segment. Accessed through get_mode().
	_mode: QrSegment.Mode
	
	# The length of this segment's unencoded data. Measured in characters for
	# numeric/alphanumeric/kanji mode, bytes for byte mode, and 0 for ECI mode.
	# Always zero or positive. Not the same as the data's bit length.
	# Accessed through get_num_chars().
	_numchars: int
	
	# The data bits of this segment. Accessed through get_data().
	_bitdata: list[int]
	
	
	# ---- Constructor (low level) ----
	
	def __init__(self, mode: QrSegment.Mode, numch: int, bitdata: Sequence[int]) -> None:
		"""Creates a new QR Code segment with the given attributes and data.
		The character count (numch) must agree with the mode and the bit buffer length,
		but the constraint isn't checked. The given bit buffer is cloned and stored."""
		if numch < 0:
			raise ValueError()
		self._mode = mode
		self._numchars = numch
		self._bitdata = list(bitdata)  # Make defensive copy
	
	
	# ---- Accessor methods ----
	
	def get_mode(self) -> QrSegment.Mode:
		"""Returns the mode field of this segment."""
		return self._mode
	
	def get_num_chars(self) -> int:
		"""Returns the character count field of this segment."""
		return self._numchars
	
	def get_data(self) -> list[int]:
		"""Returns a new copy of the data bits of this segment."""
		return list(self._bitdata)  # Make defensive copy
	
	
	# Package-private function
	@staticmethod
	def get_total_bits(segs: Sequence[QrSegment], version: int) -> Optional[int]:
		"""Calculates the number of bits needed to encode the given segments at
		the given version. Returns a non-negative number if successful. Otherwise
		returns None if a segment has too many characters to fit its length field."""
		result = 0
		for seg in segs:
			ccbits: int = seg.get_mode().num_char_count_bits(version)
			if seg.get_num_chars() >= (1 << ccbits):
				return None  # The segment's length doesn't fit the field's bit width
			result += 4 + ccbits + len(seg._bitdata)
		return result
	
	
	# ---- Constants ----
	
	# Describes precisely all strings that are encodable in numeric mode.
	_NUMERIC_REGEX: re.Pattern[str] = re.compile(r"[0-9]*")
	
	# Describes precisely all strings that are encodable in alphanumeric mode.
	_ALPHANUMERIC_REGEX: re.Pattern[str] = re.compile(r"[A-Z0-9 $%*+./:-]*")
	
	# Dictionary of "0"->0, "A"->10, "$"->37, etc.
	_ALPHANUMERIC_ENCODING_TABLE: dict[str,int] = {ch: i for (i, ch) in enumerate("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:")}
	
	
	# ---- Public helper enumeration ----
	
	class Mode:
		"""Describes how a segment's data bits are interpreted. Immutable."""
		
		_modebits: int  # The mode indicator bits, which is a uint4 value (range 0 to 15)
		_charcounts: tuple[int,int,int]  # Number of character count bits for three different version ranges
		
		# Private constructor
		def __init__(self, modebits: int, charcounts: tuple[int,int,int]):
			self._modebits = modebits
			self._charcounts = charcounts
		
		# Package-private method
		def get_mode_bits(self) -> int:
			"""Returns an unsigned 4-bit integer value (range 0 to 15) representing the mode indicator bits for this mode object."""
			return self._modebits
		
		# Package-private method
		def num_char_count_bits(self, ver: int) -> int:
			"""Returns the bit width of the character count field for a segment in this mode
			in a QR Code at the given version number. The result is in the range [0, 16]."""
			return self._charcounts[(ver + 7) // 17]
		
		# Placeholders
		NUMERIC     : QrSegment.Mode
		ALPHANUMERIC: QrSegment.Mode
		BYTE        : QrSegment.Mode
	
	# Public constants. Create them outside the class.
	Mode.NUMERIC      = Mode(0x1, (10, 12, 14))
	Mode.ALPHANUMERIC = Mode(0x2, ( 9, 11, 13))
	Mode.BYTE         = Mode(0x4, ( 8, 16, 16))



# ---- Private helper class ----

class _BitBuffer(list[int]):
	"""An appendable sequence of bits (0s and 1s). Mainly used by QrSegment."""
	
	def append_bits(self, val: int, n: int) -> None:
		"""Appends the given number of low-order bits of the given
		value to this buffer. Requires n >= 0 and 0 <= val < 2^n."""
		if (n < 0) or (val >> n != 0):
			raise ValueError("Value out of range")
		self.extend(((val >> i) & 1) for i in reversed(range(n)))


def _get_bit(x: int, i: int) -> bool:
	"""Returns true iff the i'th bit of x is set to 1."""
	return (x >> i) & 1 != 0



class DataTooLongError(ValueError):
	"""Raised when the supplied text does not fit in any QR Code version (up to
	version 40, the format's maximum size) -- not expected in practice for the
	short PEM keys FSS encodes into a QR code."""
	pass

ENGINE_FILES = (
    ("fss3", "fss_core_2_3_0.py", "FSS3 engine: all encryption and decryption"),
    ("core", "fss_core_1_1_1.py", "legacy engine: reads old FSS1/FSS2 files"),
)
_STARTUP_TITLE = 'File Secure Suite cannot start'


def _startup_error(message: str) -> None:
    """Show a startup error in a window as well as in the console, so it is seen
    also when the program is started with a double click, then exit."""
    shown = False
    try:
        from PySide6.QtWidgets import QApplication, QMessageBox
        app = QApplication.instance() or QApplication(sys.argv)
        QMessageBox.critical(None, _STARTUP_TITLE, message)
        app.processEvents()
        shown = True
    except Exception:
        pass
    if not shown and sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, message, _STARTUP_TITLE, 0x10)
        except Exception:
            pass
    sys.exit(message)


def _load_engine(file_name: str):
    """Load an engine only from the program's own folder, by its full path.
    Python is never asked to search for it elsewhere, so a file with the same
    name in another folder (installed libraries, PYTHONPATH, the current
    folder) can never take its place."""
    path = os.path.join(PROGRAM_DIR, file_name)
    module_name = os.path.splitext(file_name)[0]
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return module


FROZEN = bool(getattr(sys, "frozen", False))   # running as a packaged program (.exe)
PROGRAM_DIR = os.path.dirname(os.path.realpath(os.path.abspath(__file__)))
LEGACY_FILE = "fss_core_1_1_1.py"
core = None             # legacy engine, None when it is not loaded
LEGACY_PROBLEM = ""     # why it is not loaded: "missing" or the loading error

if FROZEN:
    # Packaged program: the engines are compiled inside the .exe archive
    # (PyInstaller finds them through these imports). They are not .py files
    # on disk, so they cannot be replaced from outside the program.
    try:
        import fss_core_2_3_0 as fss3   # FSS3 engine: all encryption
    except Exception as e:
        _startup_error(
            'File Secure Suite cannot start because its FSS3 engine is missing from this program '
            f'({e}).\n\n'
            'The program was packaged without fss_core_2_3_0.py or without the cryptography '
            'library. Download File Secure Suite again from its official page.'
        )
    try:
        import fss_core_1_1_1 as core   # legacy engine: old FSS1/FSS2 files (read-only)
    except Exception as e:
        core, LEGACY_PROBLEM = None, str(e) or type(e).__name__
else:
    # Python script: the engines are loaded only from the program's own folder.
    if not os.path.isfile(os.path.join(PROGRAM_DIR, "fss_core_2_3_0.py")):
        _startup_error(
            'File Secure Suite cannot start because the FSS3 engine fss_core_2_3_0.py is missing '
            'from its folder\n'
            f'({PROGRAM_DIR}).\n\n'
            'Copy fss_core_2_3_0.py next to FileSecureSuite_3_5_5.py. The engines are loaded '
            'only from this folder.'
        )
    try:
        fss3 = _load_engine("fss_core_2_3_0.py")   # FSS3 engine: all encryption
    except Exception as e:
        _startup_error(
            f'File Secure Suite cannot start because the FSS3 engine could not be loaded ({e}).\n\n'
            'The engine file is present, so the cause is probably an installed library. FSS3 '
            'needs a version of cryptography that supports ML-KEM. Update it with this command.\n\n'
            'pip install -U cryptography'
        )
    if not os.path.isfile(os.path.join(PROGRAM_DIR, LEGACY_FILE)):
        LEGACY_PROBLEM = "missing"
    else:
        try:
            core = _load_engine(LEGACY_FILE)        # legacy engine: old FSS1/FSS2 files (read-only)
        except Exception as e:
            core, LEGACY_PROBLEM = None, str(e) or type(e).__name__

LEGACY_LOADED = core is not None
if LEGACY_LOADED:
    LEGACY_STATE_TEXT = f"Legacy core {core.CORE_VERSION}"
elif LEGACY_PROBLEM == "missing":
    LEGACY_STATE_TEXT = "Legacy core not loaded"
else:
    LEGACY_STATE_TEXT = "Legacy core not loaded (damaged)"


def _legacy_unavailable(data=b"", what: str = "file") -> "CryptoError":
    """The error to show when old FSS1/FSS2 content arrives and the legacy engine
    is not loaded. Says plainly whether the content really looks old or is simply
    not an FSS3 one."""
    why = ("the file fss_core_1_1_1.py is not in the program's folder"
           if LEGACY_PROBLEM == "missing" else
           f"fss_core_1_1_1.py is in the folder but could not be loaded ({LEGACY_PROBLEM})")
    try:
        generation = fss3.detect_generation(data) if data else None
    except Exception:
        generation = None
    if generation in ("FSS1", "FSS2") or what.startswith("old"):
        head = f"This is an {what if what.startswith('old') else 'old ' + generation + ' ' + what}."
    else:
        head = (f'This is not an FSS3 {what}. If it is an old FSS1 or FSS2 {what}, only the legacy '
                'engine can open it.')
    fix = ("Put fss_core_1_1_1.py next to the program" if LEGACY_PROBLEM == "missing" else
           "Replace fss_core_1_1_1.py with a good copy")
    return CryptoError(f'{head} The legacy engine is not loaded because {why}. {fix} and start the '
                       'program again to open old files.')


# ---------------------------------------------------------------------------
# Protected file handling
# ---------------------------------------------------------------------------
# Reading files within size limits, private folders, refusal of symbolic links
# and reparse points, safe output names and the free-memory check. They used to
# live in the legacy engine fss_core_1_1_1; since 3.3.3 they belong to the
# program, and the legacy engine is used only to read old FSS1/FSS2 files.
# The code is unchanged.

os.umask(0o077)  # Only owner can read/write files by default.

IS_WINDOWS = platform.system() == 'Windows'
IS_LINUX = platform.system() == 'Linux'
IS_MAC = platform.system() == 'Darwin'

# Encryption runs in memory: absolute limits on what is read.
MAX_FILE_SIZE = 1 * 1024 * 1024 * 1024  # 1 GiB
MAX_TEXT_SIZE = 1024 * 1024
MAX_ENCRYPTED_SIZE = MAX_FILE_SIZE + 4096
MAX_ENCODED_SIZE = 4 * ((MAX_ENCRYPTED_SIZE + 2) // 3)
# Allow for simultaneous input, output, and optional Base64 buffers.
MEMORY_SAFETY_MARGIN = 5.0
CLIPBOARD_CLEAR_TIMEOUT = 15
MIN_ENCRYPTED_SIZE = 32

def reject_links(path):
    """Reject symlinks and Windows reparse points in existing path components."""
    candidate = Path(os.path.abspath(path))
    for part in (candidate, *candidate.parents):
        try:
            info = os.lstat(part)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('Links are not accepted here. Choose the original file or folder.')

def protect_path(path, create_file=False):
    """Apply owner-only permissions; fail closed if protection cannot be set.

    Windows uses a protected DACL granting full control only to the current
    process user and LocalSystem. Administrative takeover remains possible.
    """
    reject_links(path)
    if not IS_WINDOWS:
        if create_file:
            return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        os.chmod(path, 0o700 if os.path.isdir(path) else 0o600)
        return
    import ctypes
    from ctypes import wintypes
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                         wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    advapi.SetFileSecurityW.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    sid_text = wintypes.LPWSTR()
    descriptor = ctypes.c_void_p()
    try:
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        needed = wintypes.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if not needed.value:
            raise ctypes.WinError(ctypes.get_last_error())
        info = ctypes.create_string_buffer(needed.value)
        if not advapi.GetTokenInformation(token, 1, info, needed.value, ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first member is PSID.
        sid = ctypes.cast(info, ctypes.POINTER(ctypes.c_void_p))[0]
        if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(sid_text)):
            raise ctypes.WinError(ctypes.get_last_error())
        inherit = 'OICI' if os.path.isdir(path) else ''
        sddl = f'D:P(A;{inherit};FA;;;{sid_text.value})(A;{inherit};FA;;;SY)'
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if create_file:
            # Apply the DACL at creation: no interval with inherited permissions.
            import msvcrt
            class SecurityAttributes(ctypes.Structure):
                _fields_ = [('length', wintypes.DWORD), ('descriptor', ctypes.c_void_p),
                            ('inherit_handle', wintypes.BOOL)]
            attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
            kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                ctypes.POINTER(SecurityAttributes), wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
            kernel.CreateFileW.restype = wintypes.HANDLE
            handle = kernel.CreateFileW(str(path), 0x40000000, 0, ctypes.byref(attributes), 1, 0x80, None)
            if handle == ctypes.c_void_p(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
            except Exception:
                kernel.CloseHandle(handle)
                raise
        if not advapi.SetFileSecurityW(str(path), 0x80000004, descriptor):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        if descriptor:
            kernel.LocalFree(descriptor)
        if sid_text:
            kernel.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
        if token:
            kernel.CloseHandle(token)

def ensure_private_directory(path):
    reject_links(path)
    os.makedirs(path, mode=0o700, exist_ok=True)
    protect_path(path)

def read_limited(path, limit):
    reject_links(path)
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError(f'Input must be a regular file no larger than {limit} bytes')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('Input changed or exceeds size limit')
        data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError('Input exceeds size limit')
        return data

def get_available_memory_bytes() -> Optional[int]:
    """Best-effort free-RAM probe. Returns None if it cannot be determined
    on this platform; callers must treat None as 'unknown', not 'zero'."""
    try:
        if IS_WINDOWS:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ('dwLength', ctypes.c_ulong),
                    ('dwMemoryLoad', ctypes.c_ulong),
                    ('ullTotalPhys', ctypes.c_uint64),
                    ('ullAvailPhys', ctypes.c_uint64),
                    ('ullTotalPageFile', ctypes.c_uint64),
                    ('ullAvailPageFile', ctypes.c_uint64),
                    ('ullTotalVirtual', ctypes.c_uint64),
                    ('ullAvailVirtual', ctypes.c_uint64),
                    ('ullAvailExtendedVirtual', ctypes.c_uint64),
                ]

            status = MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return None
            return int(status.ullAvailPhys)
        names = getattr(os, 'sysconf_names', {})
        if hasattr(os, 'sysconf') and 'SC_AVPHYS_PAGES' in names and 'SC_PAGE_SIZE' in names:
            pages = os.sysconf('SC_AVPHYS_PAGES')
            page_size = os.sysconf('SC_PAGE_SIZE')
            if pages >= 0 and page_size > 0:
                return int(pages) * int(page_size)
    except Exception:
        pass
    return None

def check_available_memory(required_bytes: int, margin: float = MEMORY_SAFETY_MARGIN):
    """Refuse only when we can positively confirm memory is insufficient.

    An in-memory operation on a file this size needs roughly `margin` times
    its size at once (source buffer, output buffer, optional base64 copy).
    If the free-RAM probe is unavailable on this platform, we proceed
    without blocking: an unverifiable guess is worse than no guess, and we
    would rather risk a rare, user-visible failure on an unsupported
    platform than reject valid operations we cannot actually check.
    """
    needed = int(required_bytes * margin)
    available = get_available_memory_bytes()
    if available is not None and available < needed:
        raise ValueError(
            f'Not enough free memory for this operation. It needs about {format_size(needed)} and only {format_size(available)} is '
            'available. Close other programs or use a smaller file.'
        )

def safe_display(value: str) -> str:
    """Escape terminal controls without modifying saved/copied plaintext."""
    return ''.join(c if c.isprintable() or c in '\n\t' else '\\x%02x' % ord(c)
                   for c in value).replace('\r', '\\r')

def sanitize_filename(filepath: str) -> str:
    basename = os.path.basename(filepath)
    basename = basename.replace('/', '_').replace('\\', '_').replace('..', '_')
    basename = ''.join(c if ord(c) >= 32 and ord(c) < 127 and c not in '<>:"|?*' else '_'
                       for c in basename)
    return basename

def output_basename(name: str) -> str:
    """Keep ordinary Unicode filenames; strip paths and Windows-unsafe characters."""
    name = name.replace('\\', '/').rsplit('/', 1)[-1]
    name = ''.join(c if c.isprintable() and c not in '<>:"/\\|?*' else '_' for c in name)
    name = name.strip().rstrip('.') or 'file'
    reserved = {'CON', 'PRN', 'AUX', 'NUL'} | {f'{p}{n}' for p in ('COM', 'LPT') for n in range(1, 10)}
    if name.split('.')[0].upper() in reserved:
        name = '_' + name
    return name

def get_unique_filename(base_name: str, extension: str = "") -> str:
    base_name = sanitize_filename(base_name)[:80] or 'file'
    extension = sanitize_filename(extension)[:160] if extension else ''
    suffix = '.' + extension.lstrip('.') if extension else ''
    return f'{base_name}_{secrets.token_hex(16)}{suffix}'

def get_key_base_name(keyname: str, public_fingerprint: str, token: str) -> str:
    """Shared base name for a generated key pair's private/public/info files.

    This is a human-readable label only: nothing in this program re-parses
    it later to identify a key (decryption always reads the key's actual
    content and recomputes its fingerprint). If you rename the .pem files
    afterwards, this shared name is not kept in sync automatically - the
    full fingerprint written inside the matching _info.txt is what lets you
    re-associate files by content rather than by name.
    """
    short_fingerprint = public_fingerprint[:12].upper()
    return f"{sanitize_filename(keyname)[:80]}_{short_fingerprint}_{token}"

def get_key_info_filename(base_name: str) -> str:
    return f"{base_name}_info.txt"

def format_size(bytes_size: int) -> str:
    for unit in ['B', 'KB', 'MB', 'GB']:
        if bytes_size < 1024.0:
            return f"{bytes_size:.2f} {unit}"
        bytes_size /= 1024.0
    return f"{bytes_size:.2f} TB"


try:
    from PySide6.QtCore import Qt, QThread, Signal, QObject, QUrl, QTimer, QEvent, QPointF
    from PySide6.QtNetwork import QLocalServer, QLocalSocket
    from PySide6.QtGui import (QGuiApplication, QDragEnterEvent, QDropEvent, QIcon,
                               QFont, QDesktopServices, QImage, QPixmap, QPainter, QPen, QColor)
    from PySide6.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
        QPushButton, QFileDialog, QLineEdit, QComboBox, QButtonGroup, QFrame,
        QProgressBar, QToolButton, QStackedWidget, QScrollArea, QPlainTextEdit,
        QSplitter, QMessageBox, QSizePolicy, QCheckBox,
        QStyle, QStyleOptionButton, QInputDialog,
    )
except ImportError:
    _startup_error(
        'PySide6 is not installed.\n'
        'Install it with this command.\n\n'
        'pip install PySide6 cryptography\n\n'
        'Then start the program again.\n\n'
        'python FileSecureSuite_3_5_5.py'
    )


# ---------------------------------------------------------------------------
# Texts of the ecosystem (File Secure Suite 3, SonarLink, QRVaultLink)
# The same code is in the three desktop apps (and in Java in the three mobile apps):
# a text copied from a normal QR reader (QRVaultLink QR) or from a normal ggwave
# receiver (SonarLink packets) gives back the FSS3 container, or the content when
# it was not encrypted. The formats of QR codes and packets do not change.
# ---------------------------------------------------------------------------

ECO_B45 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'
ECO_MAX_BLOB = 300 * 1024
ECO_MAX_TEXT = 2 * 1024 * 1024
_ECO_SL_CHAT = re.compile(r'SL3\|([AKR])\|([a-z2-9]{2})([1-9])([1-9])\|([A-Za-z0-9+/=]*)')
_ECO_SL_HEAD = re.compile(r'SL3\|H\|([A-Z0-9]{2,4})\|(\d{2})\|([0-9a-fA-F]{64})')
_ECO_SL_DATA = re.compile(r'SL3\|D\|(\d{2})\|([A-Za-z0-9+/=]+)')


class EcoTextError(ValueError):
    """A SonarLink or QRVaultLink text that cannot be used (incomplete, damaged, old)."""


def _eco_b45decode(text: str) -> bytes:
    out = bytearray()
    try:
        for i in range(0, len(text), 3):
            chunk = text[i:i + 3]
            vals = [ECO_B45.index(c) for c in chunk]
            if len(vals) == 3:
                n = vals[0] + vals[1] * 45 + vals[2] * 2025
                if n > 0xFFFF:
                    raise ValueError
                out += bytes((n >> 8, n & 0xFF))
            elif len(vals) == 2:
                n = vals[0] + vals[1] * 45
                if n > 0xFF:
                    raise ValueError
                out.append(n)
            else:
                raise ValueError
    except ValueError:
        raise EcoTextError('The QR text is damaged (invalid Base45): copy it again from the QR reader.') from None
    return bytes(out)


def _eco_gunzip(data: bytes) -> bytes:
    import zlib
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, ECO_MAX_BLOB + 1)
    if len(out) > ECO_MAX_BLOB or d.unconsumed_tail:
        raise EcoTextError('The QR content is too large.')
    return out


def _eco_name(raw: str) -> str:
    name = (raw or '').replace('\\', '/').split('/')[-1]
    name = ''.join('_' if ord(c) < 32 or c in '<>:"/\\|?*\x7f' else c for c in name).strip().rstrip('.')
    return name if name not in ('', '..') else 'file'


def _eco_check_fss3(blob: bytes, source: str, allow_fss2: bool = False) -> bytes:
    if blob[:4] == b'FSS2':
        if allow_fss2:
            return blob
        raise EcoTextError(f'This was encrypted by an earlier {source} (old FSS2 format): File Secure '
                           'Suite 3 desktop still opens it (Decrypt).')
    if blob[:4] != b'FSS3' or len(blob) < 8:
        raise EcoTextError(f'The {source} text does not contain FSS3 encrypted data.')
    return blob


def _eco_qr_blocks(text: str):
    """[(meta, body)] for every QRVaultLink QR text in the paste."""
    blocks, meta, body = [], None, []
    for line in text.replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        head = None
        s = line.strip()
        if s.startswith('{') and s.endswith('}') and '"id"' in s:
            try:
                head = json.loads(s)
            except ValueError:
                head = None
        if isinstance(head, dict) and 'q' in head:
            if meta is not None:
                blocks.append((meta, ''.join(body)))
            meta, body = head, []
        elif meta is not None:
            body.append(line.replace('\x00', ''))
    if meta is not None:
        blocks.append((meta, ''.join(body)))
    return blocks


def _eco_qr(blocks, allow_fss2: bool = False) -> dict:
    groups = {}
    for meta, body in blocks:
        if meta.get('q') == 1 or meta.get('v') == 1:
            raise EcoTextError('This is a QR code of QRVaultLink 1.0: open it with QRVaultLink desktop.')
        if meta.get('q') != 2:
            raise EcoTextError('Unknown QRVaultLink QR code.')
        if meta.get('f') == 1:
            raise EcoTextError('This is a frame of an animated QR: read the whole animation with '
                               'QRVaultLink, then use "Copy as FSS3 text".')
        i, t = meta.get('i'), meta.get('t')
        if not isinstance(i, int) or not isinstance(t, int) or not 1 <= i <= t <= 120:
            raise EcoTextError('QR text with impossible numbering.')
        g = groups.setdefault(str(meta.get('id', ''))[:64], {'meta': meta, 't': t, 'parts': {}})
        if g['t'] != t:
            raise EcoTextError('Parts of the same QR set disagree.')
        g['parts'][i] = body.rstrip('\n')
    complete = [g for g in groups.values() if len(g['parts']) == g['t']]
    if not complete:
        g = next(iter(groups.values()))
        missing = [n for n in range(1, g['t'] + 1) if n not in g['parts']]
        shown = ', '.join(str(n) for n in missing[:20]) + ('…' if len(missing) > 20 else '')
        raise EcoTextError(f'Only {len(g["parts"])} of {g["t"]} QR codes of this set were pasted: '
                           f'missing {shown}. Paste all of them together.')
    if len(complete) > 1:
        raise EcoTextError('The text holds several QR sets: paste one at a time.')
    g = complete[0]
    meta = g['meta']
    if meta.get('e') == 'b45':
        blob = b''.join(_eco_b45decode(g['parts'][n]) for n in range(1, g['t'] + 1))
    else:
        try:
            blob = base64.b64decode(''.join(g['parts'][n] for n in range(1, g['t'] + 1)), validate=True)
        except (ValueError, TypeError):
            raise EcoTextError('The QR text is damaged (invalid Base64).') from None
    if len(blob) > ECO_MAX_BLOB:
        raise EcoTextError('The QR content is too large.')
    if hashlib.sha256(blob).hexdigest()[:16] != str(meta.get('h', '')):
        raise EcoTextError('The QR text failed its integrity check: copy it again from the QR reader.')
    alg = meta.get('a')
    if alg == 'R':
        raise EcoTextError('These QR codes were encrypted for a public key (RSA) by an earlier '
                           'QRVaultLink: keys are no longer used.')
    if alg == 'A':
        return {'source': 'QRVaultLink', 'container': _eco_check_fss3(blob, 'QRVaultLink', allow_fss2)}
    if alg != 'N':
        raise EcoTextError('Unknown QR content.')
    data = _eco_gunzip(blob) if meta.get('c') == 1 else blob
    is_file = meta.get('k') == 'f'
    return {'source': 'QRVaultLink', 'plain': data, 'file': is_file,
            'name': _eco_name(str(meta.get('n', ''))) if is_file else ''}


def _eco_sonarlink(text: str, allow_fss2: bool = False) -> dict:
    heads = _ECO_SL_HEAD.findall(text)
    datas = _ECO_SL_DATA.findall(text)
    if heads or datas:
        if not heads:
            raise EcoTextError('The first SonarLink packet (SL3|H|…) is missing: paste all the packets, '
                               'from the first to the last.')
        kind, count, digest = heads[-1]
        if kind in ('PUB', 'PRV') or (kind == 'FS2' and not allow_fss2):
            raise EcoTextError('This was sent by an older SonarLink (old FSS2 format or RSA keys): File '
                               'Secure Suite 3 desktop still opens an FSS2 file (Decrypt).')
        count = int(count)
        parts = {}
        for index, piece in datas:
            index = int(index)
            if index < count:
                parts[index] = piece
        missing = [n + 1 for n in range(count) if n not in parts]
        if missing:
            shown = ', '.join(str(n) for n in missing[:20]) + ('…' if len(missing) > 20 else '')
            raise EcoTextError(f'{count - len(missing)} of {count} SonarLink packets were pasted: '
                               f'missing {shown}. Ask to send it again.')
        try:
            payload = base64.b64decode(''.join(parts[n] for n in range(count)), validate=True)
        except (ValueError, TypeError):
            raise EcoTextError('The SonarLink packets are damaged (invalid Base64).') from None
        if hashlib.sha256(payload).hexdigest() != digest.lower():
            raise EcoTextError('The SonarLink packets failed the integrity check: some packet was '
                               'received wrong. Ask to send it again.')
        if kind in ('FS3', 'FS2'):
            return {'source': 'SonarLink', 'container': _eco_check_fss3(payload, 'SonarLink', allow_fss2)}
        if kind == 'TXT':
            name, sep, data = payload.partition(b'\x00')
            if not sep:
                raise EcoTextError('The SonarLink file has no name.')
            return {'source': 'SonarLink', 'plain': data, 'file': True,
                    'name': _eco_name(name.decode('utf-8', errors='replace'))}
        raise EcoTextError(f'Unknown SonarLink content ({kind}).')
    chats = _ECO_SL_CHAT.findall(text)
    messages = {}
    for kind, mid, i, n, piece in chats:
        m = messages.setdefault(mid, {'kind': kind, 'n': int(n), 'parts': {}})
        if m['n'] != int(n) or m['kind'] != kind:
            raise EcoTextError('Packets of the same SonarLink message disagree.')
        m['parts'][int(i)] = piece
    complete = [m for m in messages.values() if len(m['parts']) == m['n']]
    if not complete:
        m = next(iter(messages.values()))
        missing = [k for k in range(1, m['n'] + 1) if k not in m['parts']]
        raise EcoTextError(f'{len(m["parts"])} of {m["n"]} packets of the SonarLink message were pasted: '
                           f'missing {", ".join(str(k) for k in missing)}.')
    if len(complete) > 1:
        raise EcoTextError('The text holds several SonarLink messages: paste one at a time.')
    m = complete[0]
    if m['kind'] in ('K', 'R'):
        raise EcoTextError('This is a message of a keys (RSA) chat of an older SonarLink: keys are no '
                           'longer used.')
    try:
        blob = base64.b64decode(''.join(m['parts'][k] for k in range(1, m['n'] + 1)), validate=True)
    except (ValueError, TypeError):
        raise EcoTextError('The SonarLink packets are damaged (invalid Base64).') from None
    return {'source': 'SonarLink', 'container': _eco_check_fss3(blob, 'SonarLink', allow_fss2)}


def eco_parse(text, allow_fss2: bool = False) -> Optional[dict]:
    """None if the text is neither SonarLink packets nor a QRVaultLink QR text.
    Otherwise {'source', 'container': FSS3 bytes} or, when it was not encrypted,
    {'source', 'plain': bytes, 'file': bool, 'name': str}. EcoTextError if it is
    one of them but incomplete, damaged or from an older version. allow_fss2 (File
    Secure Suite 3 desktop, which still reads FSS2): an old FSS2 container is returned."""
    if not isinstance(text, str) or len(text) > ECO_MAX_TEXT:
        return None
    if 'SL3|' in text and (_ECO_SL_HEAD.search(text) or _ECO_SL_DATA.search(text)
                           or _ECO_SL_CHAT.search(text)):
        return _eco_sonarlink(text, allow_fss2)
    if '"q"' in text and '"id"' in text:
        blocks = _eco_qr_blocks(text)
        if blocks:
            return _eco_qr(blocks, allow_fss2)
    return None


ECO_BEGIN = '-----BEGIN FSS3 MESSAGE-----'
ECO_END = '-----END FSS3 MESSAGE-----'


def eco_fss3_armor(container: bytes) -> str:
    """The FSS3 block (as File Secure Suite 3 writes it): Base64 in lines of 76 characters."""
    body = base64.b64encode(bytes(container)).decode('ascii')
    lines = [body[i:i + 76] for i in range(0, len(body), 76)]
    return '\n'.join([ECO_BEGIN, *lines, ECO_END]) + '\n'


def eco_fss3_from_text(text) -> Optional[bytes]:
    """The FSS3 container of an FSS3 block (also inside a longer text, also quoted with '>')
    or of a one-line Base64; None if the text holds neither."""
    if not isinstance(text, str) or len(text) > ECO_MAX_TEXT:
        return None
    start = text.find(ECO_BEGIN)
    if start >= 0:
        end = text.find(ECO_END, start + len(ECO_BEGIN))
        if end < 0:
            raise EcoTextError('The FSS3 block is incomplete: its END line is missing.')
        lines = text[start + len(ECO_BEGIN):end].splitlines()
        body = ''.join(re.sub(r'^[\s>]*', '', line).strip() for line in lines)
    else:
        body = ''.join(text.split())
        if not body.startswith('RlNTM'):          # Base64 of "FSS3" / "FSS2"
            return None
    try:
        data = base64.b64decode(body, validate=True)
    except (ValueError, TypeError):
        raise EcoTextError('The FSS3 text is damaged (invalid Base64).') from None
    if data[:4] not in (b'FSS3', b'FSS2'):
        return None
    return data


def eco_read_text(text) -> Optional[dict]:
    """Any text of the ecosystem: an FSS3 block or Base64, SonarLink packets, a QRVaultLink
    QR text. Same result as eco_parse (source 'FSS3' for a block); None if none of them."""
    container = eco_fss3_from_text(text)
    if container is not None:
        return {'source': 'FSS3', 'container': _eco_check_fss3(container, 'FSS3')}
    return eco_parse(text)


def _app_data_dir() -> str:
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


APP_DIR = _app_data_dir()
DATA_DIR = os.path.join(APP_DIR, 'FSS_Data')               # everything the program saves
# Encrypted and readable results never share a folder, so that a readable file is not sent by mistake.
ENCRYPTED_DIR = os.path.join(DATA_DIR, 'encrypted')      # .fss3 files, messages, .b64 copies
DECRYPTED_DIR = os.path.join(DATA_DIR, 'decrypted')      # decrypted files and texts: NOT encrypted
KEYS_DIR = os.path.join(DATA_DIR, 'keys')
CONTACTS_DIR = os.path.join(DATA_DIR, 'contacts')          # public keys of other people
REMOVED_CONTACTS_DIR = os.path.join(CONTACTS_DIR, 'removed')
BACKUP_DIR = os.path.join(DATA_DIR, 'backup')
LOG_DIR = os.path.join(DATA_DIR, 'logs')
LOG_FILE = os.path.join(LOG_DIR, 'encryption_audit.log')

CREDITS_LNURL = ('lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhw'
                 'm30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq')
CREDITS_QR_MATRIX = (
    '11111110001010100001110100001011101111111', '10000010010000000010000001011110001000001',
    '10111010111000000001111110101000101011101', '10111010111010101011100001111100001011101',
    '10111010110101110011011101100011101011101', '10000010101011010110001011110100001000001',
    '11111110101010101010101010101010101111111', '00000000110010001001011100011011000000000',
    '10111110011010010101101101010111101111100', '00010100010000010011010110101001011111111',
    '11001010110011001100000010110010000010000', '10000000110111010000110110100000010001010',
    '01001111001111010100101101110100100000111', '11001001001110100001100101101001111110001',
    '10111010111000011100110000111000101001000', '00011101110000000011010010111010010111010',
    '10010011000100100100000001001101110001111', '00101100000101000101111111101111101111011',
    '10001011111000001100100010010110000000100', '11110101111001000110111000010000100010011',
    '11010011111100010000001011100100100101110', '10000100111110011111111101101101111110111',
    '11011011100000101110110010011010110101100', '00101000000000001001011000001011001010010',
    '11110010000101100101001011111101100101111', '10100000001000100001110101001011101111111',
    '11001111001110001000011010011110011100100', '01001101110110110010010010011010111001000',
    '10000111110110011100001101110110100101110', '11110000001000001011100100001001011110011',
    '10100011110001110100010011011000010010100', '10010101011111101000110100111000100010011',
    '10111110111111101100100011000100111111101', '00000000100111111001111100101011100011001',
    '11111110000100100010000010110001101010010', '10000010100010110001010010110001100011010',
    '10111010111011011010001001001100111110111', '10111010111111011101101100101010000101011',
    '10111010101000101000111011110101011110100', '10000010010001011010011110110000100111010',
    '11111110100111010000101111111101000110100',
)


# ---------------------------------------------------------------------------
# Files opened from the system: icons, double click, running window
# ---------------------------------------------------------------------------
# In Windows the program connects its file types at startup, for the current user
# only and without administrator rights. A type that another program opens is
# left alone, and a type turned off in About stays off. A file opened this way is
# only loaded in its page: passwords are always asked and nothing is saved without
# a confirmation.

ICON_DIR = os.path.join(getattr(sys, '_MEIPASS', PROGRAM_DIR), 'icons')
PROGRAM_ICON = os.path.join(ICON_DIR, 'FileSecureSuite.ico')
# Extension, registered name, description in Windows, label in About, icon number
# inside the packaged program (0 is the icon of the program itself).
FILE_TYPES = (
    ('.fss3', 'FileSecureSuite.EncryptedFile', 'FSS3 encrypted file',
     'Encrypted files (.fss3) open in Decrypt', 1),
    ('.fss3pub', 'FileSecureSuite.PublicKey', 'FSS3 public key',
     'Public keys (.fss3pub) open in Contacts', 3),
    ('.fss3key', 'FileSecureSuite.PrivateKey', 'FSS3 private key',
     'Private keys (.fss3key) open in Key Management', 2),
)
_TURNED_OFF = 'Software\\FileSecureSuite\\TurnedOff'     # extensions the user turned off
_CLASSES = 'Software\\Classes\\'
_USER_CHOICE = 'Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\{}\\UserChoice'


def _reg_read(key: str, name: str = '', root: str = 'HKEY_CURRENT_USER') -> str:
    import winreg
    try:
        with winreg.OpenKey(getattr(winreg, root), key) as handle:
            return str(winreg.QueryValueEx(handle, name)[0])
    except OSError:
        return ''


def _reg_write(key: str, value: str, name: str = ''):
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_WRITE) as handle:
        winreg.SetValueEx(handle, name, 0, winreg.REG_SZ, value)


def _reg_value_names(key: str) -> list:
    import winreg
    names = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
            while True:
                names.append(winreg.EnumValue(handle, len(names))[0])
    except OSError:
        return names


def _reg_delete_value(key: str, name: str = ''):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as handle:
            winreg.DeleteValue(handle, name)
    except OSError:
        pass


def _reg_delete_tree(key: str):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
            while True:
                _reg_delete_tree(key + '\\' + winreg.EnumKey(handle, 0))
    except OSError:
        pass
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
    except OSError:
        pass


def _open_command() -> str:
    """The command Windows runs to open a file with this copy of the program."""
    if FROZEN:
        return f'"{sys.executable}" "%1"'
    windowless = os.path.join(os.path.dirname(sys.executable), 'pythonw.exe')
    python = windowless if os.path.isfile(windowless) else sys.executable
    return f'"{python}" "{os.path.abspath(__file__)}" "%1"'


def _command_program(command: str) -> str:
    """The program file named in a command written by _open_command."""
    parts = [part for part in re.findall(r'"([^"]*)"', command) if part != '%1']
    return parts[-1] if parts else ''


def _registered_command(type_name: str) -> str:
    return _reg_read(f'{_CLASSES}{type_name}\\shell\\open\\command')


def _refresh_windows_icons():
    import ctypes
    try:
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)   # SHCNE_ASSOCCHANGED
    except Exception:
        pass


def _write_file_type(entry: tuple):
    extension, type_name, description, _label, icon_number = entry
    _reg_write(_CLASSES + type_name, description)
    _reg_write(_CLASSES + type_name, APP_VERSION, 'ProgramVersion')
    icon_file = os.path.join(ICON_DIR, extension[1:] + '.ico')
    icon = (f'"{sys.executable}",{icon_number}' if FROZEN
            else icon_file if os.path.isfile(icon_file) else '')
    if icon:
        _reg_write(f'{_CLASSES}{type_name}\\DefaultIcon', icon)
    _reg_write(f'{_CLASSES}{type_name}\\shell\\open', 'File Secure Suite', 'FriendlyAppName')
    _reg_write(f'{_CLASSES}{type_name}\\shell\\open\\command', _open_command())


def file_type_state(entry: tuple) -> dict:
    """How Windows treats an extension now.
    connected: to this program. copy: path of another copy of it, when that one answers.
    other: another program opens the type. chosen: the user chose a program in Windows."""
    extension, type_name = entry[:2]
    current = (_reg_read(_CLASSES + extension)
               or _reg_read(extension, root='HKEY_CLASSES_ROOT'))
    connected = current == type_name
    command = _registered_command(type_name) if connected else ''
    choice = _reg_read(_USER_CHOICE.format(extension), 'ProgId')
    return {
        'connected': connected,
        'copy': _command_program(command) if connected and command != _open_command() else '',
        'other': bool(current and not connected
                      and _reg_read(f'{current}\\shell\\open\\command', root='HKEY_CLASSES_ROOT')),
        'chosen': bool(choice) and choice != type_name,
    }


def connect_file_type(entry: tuple, on: bool):
    """Connect an extension to this program, or give it back to the program that
    had registered it before, if it is still there."""
    extension, type_name = entry[:2]
    programs = f'{_CLASSES}{extension}\\OpenWithProgids'
    try:
        if on:
            _write_file_type(entry)
            _reg_write(programs, '', type_name)
            _reg_write(_CLASSES + extension, type_name)
        else:
            if _reg_read(_CLASSES + extension) == type_name:
                earlier = next((name for name in _reg_value_names(programs)
                                if name != type_name and _reg_read(_CLASSES + name)), '')
                if earlier:
                    _reg_write(_CLASSES + extension, earlier)
                else:
                    _reg_delete_value(_CLASSES + extension)
            _reg_delete_value(programs, type_name)
            _reg_delete_tree(_CLASSES + type_name)
    except OSError as e:
        raise CryptoError('Windows did not allow the change. An antivirus or a company rule may '
                          f'block it ({e}).')
    _refresh_windows_icons()


def _version_numbers(version: str) -> tuple:
    return tuple(int(part) for part in re.findall(r'\d+', version))


def choose_file_type(entry: tuple, on: bool):
    """Connect or disconnect an extension at the request of the user, and remember it."""
    connect_file_type(entry, on)
    try:
        if on:
            _reg_delete_value(_TURNED_OFF, entry[0])
        else:
            _reg_write(_TURNED_OFF, '1', entry[0])
    except OSError:
        pass


def update_file_types():
    """At startup, connect the types that are free and update the connections when the
    program was moved or replaced by a newer version. A script never takes the place of
    a packaged program."""
    if not IS_WINDOWS:
        return
    changed = False
    for entry in FILE_TYPES:
        command = _registered_command(entry[1])
        if not command:
            state = file_type_state(entry)
            if not (state['other'] or state['chosen'] or _reg_read(_TURNED_OFF, entry[0])):
                try:
                    connect_file_type(entry, True)
                except CryptoError:
                    pass                    # it can be tried again in About
            continue
        if command == _open_command():
            continue
        program = _command_program(command)
        newer = (_version_numbers(APP_VERSION)
                 > _version_numbers(_reg_read(_CLASSES + entry[1], 'ProgramVersion')))
        if not os.path.isfile(program) or (newer and (FROZEN or not program.lower().endswith('.exe'))):
            try:
                _write_file_type(entry)
                changed = True
            except OSError:
                pass
    if changed:
        _refresh_windows_icons()


def file_to_open(arguments: list) -> str:
    """The file passed by the system when the program is started, as a full path."""
    path = next((value for value in arguments if value and not value.startswith('-')), '')
    return os.path.abspath(path) if path else ''


class RunningWindow(QObject):
    """Lets a file opened from the system reach the window that is already open. The
    channel belongs to the current user and to this copy of the program, and carries
    only the path of the file."""

    file_received = Signal(str)
    MAX_MESSAGE = 128 * 1024

    def __init__(self, parent=None):
        super().__init__(parent)
        self._server = QLocalServer(self)
        self._server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        self._server.newConnection.connect(self._accept)

    @staticmethod
    def _name() -> str:
        place = os.path.normcase(os.path.realpath(APP_DIR)) + '|' + os.path.expanduser('~')
        return 'FileSecureSuite-' + hashlib.sha256(place.encode('utf-8', 'surrogatepass')).hexdigest()[:24]

    @classmethod
    def send(cls, path: str) -> bool:
        """Pass a file to the open window. False when there is none or it does not answer."""
        socket = QLocalSocket()
        socket.connectToServer(cls._name())
        if not socket.waitForConnected(500):
            return False
        if IS_WINDOWS:
            try:
                import ctypes
                ctypes.windll.user32.AllowSetForegroundWindow(-1)   # let that window come forward
            except Exception:
                pass
        socket.write(json.dumps(path).encode('ascii') + b'\n')
        return socket.waitForReadyRead(3000) and bytes(socket.readAll().data()) == b'ok\n'

    def listen(self):
        if self._server.listen(self._name()):
            return
        # Another window already answers, or a name was left behind by a crash (not in Windows).
        probe = QLocalSocket()
        probe.connectToServer(self._name())
        if not probe.waitForConnected(300):
            QLocalServer.removeServer(self._name())
            self._server.listen(self._name())

    def _accept(self):
        while self._server.hasPendingConnections():
            socket = self._server.nextPendingConnection()
            socket.readyRead.connect(lambda s=socket: self._read(s))
            socket.disconnected.connect(socket.deleteLater)
            self._read(socket)

    def _read(self, socket):
        if socket.bytesAvailable() > self.MAX_MESSAGE:
            socket.abort()
            return
        if not socket.canReadLine():
            return
        try:
            path = json.loads(bytes(socket.readLine().data()))
        except ValueError:
            path = None
        if not isinstance(path, str) or not os.path.isabs(path):
            socket.abort()
            return
        socket.write(b'ok\n')
        socket.flush()
        self.file_received.emit(path)


def _flash_button_text(button: QPushButton, temporary_text: str, delay_ms: int = 2000):
    """Show temporary_text on a button (e.g. after 'Copy' or 'Save'), then
    restore whatever text it had right before this call - unless something
    else already changed it in the meantime."""
    original_text = button.text()
    button.setText(temporary_text)
    QTimer.singleShot(delay_ms, lambda: button.setText(original_text)
                       if button.text() == temporary_text else None)


def open_folder(path: str):
    """Create and open one of the suite's output folders."""
    ensure_private_directory(path)
    if not QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.abspath(path))):
        raise CryptoError(f'Could not open the folder: {path}')


def key_reference(fingerprint: Optional[str]) -> str:
    """Short key reference (first 12 digits of the public-key fingerprint), as
    used in key file names. It tells keys apart; it does not verify a key."""
    return (fingerprint or '')[:12].upper()


class TickBox(QCheckBox):
    """Check box with a clearly visible square: the style sheet draws the square,
    this draws the white tick (style sheets cannot do it without an image file)."""

    def paintEvent(self, event):
        super().paintEvent(event)
        if not self.isChecked():
            return
        option = QStyleOptionButton()
        self.initStyleOption(option)
        box = self.style().subElementRect(QStyle.SubElement.SE_CheckBoxIndicator, option, self)
        x, y, w, h = box.x(), box.y(), box.width(), box.height()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor('#ffffff'), 2.2, Qt.PenStyle.SolidLine,
                            Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawPolyline([QPointF(x + w * 0.25, y + h * 0.52),
                              QPointF(x + w * 0.43, y + h * 0.70),
                              QPointF(x + w * 0.76, y + h * 0.32)])
        painter.end()


def key_reference_option() -> tuple:
    """Check box (on by default) for the key reference in encrypted file names,
    with its note. Used by Encrypt and Multi Files, only with a public key."""
    box = TickBox('Add key reference to file name')
    box.setChecked(True)
    box.setCursor(Qt.CursorShape.PointingHandCursor)
    note = QLabel('Adds the first 12 characters of the key fingerprint to the file name, so you '
                  'can tell which key opens the file. Turn it off if the file name must not '
                  'reveal the recipient’s key.')
    note.setObjectName('fieldNote')
    note.setWordWrap(True)
    return box, note


def log_operation(operation: str, filepath: str, method: str, status: str,
                   file_hash: str = "", error: str = "", additional: str = "",
                   key_fingerprint: str = "", keyname: str = ""):
    """Write a privacy-minimized audit entry without names or content."""
    try:
        ensure_private_directory(LOG_DIR)
        # Keep the legacy nine-field format, but deliberately leave the file-name
        # and key-name fields empty. Only the short key reference is logged (the
        # same 12 digits used in file names), never the full fingerprint.
        fields = [datetime.datetime.now().isoformat(), operation,
                  '', method, status, '',
                  key_reference(key_fingerprint), additional, error]
        entry = ' | '.join(
            safe_display(str(v)).replace('\n', '\\n').replace('\t', '\\t')
                .replace('|', '\\|')[:200]
            for v in fields
        ) + '\n'
        reject_links(LOG_FILE)
        try:
            fd = protect_path(LOG_FILE, create_file=True)
        except FileExistsError:
            protect_path(LOG_FILE)
            flags = os.O_WRONLY | os.O_APPEND | getattr(os, 'O_NOFOLLOW', 0)
            fd = os.open(LOG_FILE, flags)
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            f.write(entry)
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        pass  # Audit logging is best-effort; never block a real operation on it.


def _write_atomic(path: str, data: bytes):
    path = os.path.abspath(path)
    reject_links(path)
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    candidate = os.path.join(directory, '.fss-' + secrets.token_hex(16) + '.tmp')
    try:
        fd = protect_path(candidate, create_file=True)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        reject_links(path)
        os.replace(candidate, path)
        candidate = None
    finally:
        if candidate:
            try:
                info = os.lstat(candidate)
                if stat.S_ISREG(info.st_mode):
                    os.unlink(candidate)
            except FileNotFoundError:
                pass
            except OSError:
                pass


def _cleanup_stale_temp_files(max_age_seconds: int = 24 * 60 * 60):
    """Remove only old temporary files created by this suite in its own folders."""
    cutoff = time.time() - max_age_seconds
    pattern = re.compile(r'^\.fss-[0-9a-f]{32}\.tmp$')
    for directory in (ENCRYPTED_DIR, DECRYPTED_DIR, KEYS_DIR, CONTACTS_DIR, BACKUP_DIR, LOG_DIR):
        if not os.path.isdir(directory):
            continue
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        for name in names:
            if not pattern.fullmatch(name):
                continue
            path = os.path.join(directory, name)
            try:
                info = os.lstat(path)
                if stat.S_ISREG(info.st_mode) and info.st_mtime < cutoff:
                    os.unlink(path)
            except OSError:
                pass


def export_base64_copy(source_path: str, output_path: str) -> dict:
    """Encode an encrypted file to Base64 in small chunks and save atomically."""
    source_path = os.path.abspath(source_path)
    output_path = os.path.abspath(output_path)
    reject_links(source_path)
    source_info = os.stat(source_path)
    if (not stat.S_ISREG(source_info.st_mode)
            or source_info.st_size > MAX_ENCRYPTED_SIZE):
        raise CryptoError('The encrypted source file is invalid or too large.')

    directory = os.path.dirname(output_path)
    if os.path.normcase(os.path.realpath(directory)) == os.path.normcase(os.path.realpath(ENCRYPTED_DIR)):
        ensure_private_directory(directory)
    else:
        reject_links(directory)
        if not os.path.isdir(directory):
            raise CryptoError('Choose an existing output folder.')
    reject_links(output_path)
    candidate = os.path.join(directory, '.fss-' + secrets.token_hex(16) + '.tmp')
    source_flags = (os.O_RDONLY | getattr(os, 'O_BINARY', 0)
                    | getattr(os, 'O_NOFOLLOW', 0))
    source_fd = os.open(source_path, source_flags)
    target_fd = None
    try:
        target_fd = protect_path(candidate, create_file=True)
        with os.fdopen(source_fd, 'rb') as source, os.fdopen(target_fd, 'wb') as target:
            source_fd = -1
            target_fd = None
            opened_info = os.fstat(source.fileno())
            if (not stat.S_ISREG(opened_info.st_mode)
                    or opened_info.st_size != source_info.st_size):
                raise CryptoError('The encrypted source file changed during export.')
            # A multiple of 3 preserves Base64 block boundaries between chunks.
            while True:
                chunk = source.read(3 * 1024 * 1024)
                if not chunk:
                    break
                target.write(base64.b64encode(chunk))
            target.flush()
            os.fsync(target.fileno())
        reject_links(output_path)
        os.replace(candidate, output_path)
    except Exception:
        try:
            if os.path.exists(candidate):
                os.unlink(candidate)
        except OSError:
            pass
        raise
    finally:
        if source_fd != -1:
            os.close(source_fd)
        if target_fd is not None:
            os.close(target_fd)
    return {'path': output_path}


def public_key_qr_png(public_pem: str, module_size: int = 5) -> bytes:
    """Return a PNG QR code containing the complete public-key PEM."""
    qr = QrCode.encode_text(public_pem, QrCode.Ecc.LOW)
    quiet_zone = 4
    qr_size = qr.get_size()
    image_size = (qr_size + quiet_zone * 2) * module_size
    pixels = bytearray()
    for y in range(image_size):
        pixels.append(0)  # PNG scanline filter: None
        qr_y = y // module_size - quiet_zone
        for x in range(image_size):
            qr_x = x // module_size - quiet_zone
            dark = (0 <= qr_x < qr_size and 0 <= qr_y < qr_size
                    and qr.get_module(qr_x, qr_y))
            pixels.append(0 if dark else 255)

    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        checksum = zlib.crc32(chunk_type + data) & 0xffffffff
        return struct.pack('>I', len(data)) + chunk_type + data + struct.pack('>I', checksum)

    header = struct.pack('>IIBBBBB', image_size, image_size, 8, 0, 0, 0, 0)
    return (b'\x89PNG\r\n\x1a\n'
            + png_chunk(b'IHDR', header)
            + png_chunk(b'IDAT', zlib.compress(bytes(pixels), 9))
            + png_chunk(b'IEND', b''))


def result_directory(encrypted: bool) -> str:
    """The folder for encrypted or for decrypted results, created and protected."""
    folder = ENCRYPTED_DIR if encrypted else DECRYPTED_DIR
    ensure_private_directory(folder)
    return folder


def suggest_output_path(original_name: str, encrypted_extension: str = '',
                         fingerprint: str = '') -> str:
    """Return a readable, collision-free path: with an encrypted extension in
    ENCRYPTED_DIR, without it (decrypted content) in DECRYPTED_DIR."""
    folder = result_directory(bool(encrypted_extension))
    name = output_basename(original_name)
    marker = '_' + key_reference(fingerprint) if fingerprint else ''
    if encrypted_extension:
        stem, suffix = name + marker, '.' + encrypted_extension
    else:
        stem, suffix = os.path.splitext(name)
        stem += marker
    base = os.path.normcase(os.path.realpath(folder))
    for number in range(10000):
        counter = f' ({number})' if number else ''
        candidate = os.path.join(folder, stem + counter + suffix)
        if os.path.normcase(os.path.realpath(os.path.dirname(candidate))) != base:
            raise ValueError('Output is outside the allowed directory')
        if not os.path.lexists(candidate):
            return candidate
    raise ValueError('Too many files with the same output name')


def suggest_text_path(encrypted_extension: str = '') -> str:
    folder = result_directory(bool(encrypted_extension))
    stamp = datetime.datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    suffix = '.' + encrypted_extension if encrypted_extension else '.txt'
    for number in range(10000):
        counter = f' ({number})' if number else ''
        candidate = os.path.join(folder, f'text_{stamp}{counter}{suffix}')
        if not os.path.lexists(candidate):
            return candidate
    raise ValueError('Too many text files with the same name.')


KEY_PRIVATE_EXT = '.fss3key'
KEY_PUBLIC_EXT = '.fss3pub'
LEGACY_KEY_EXT = '.pem'
BACKUP_KEY_EXTS = (KEY_PRIVATE_EXT, KEY_PUBLIC_EXT, LEGACY_KEY_EXT)
MAX_KEY_FILE_SIZE = 64 * 1024
METHOD_LABELS = {'aes': 'Password', 'rsa': 'Keys'}


def display_fingerprint(fingerprint: str) -> str:
    """Upper-case groups of four: easy to read aloud and wraps in narrow panels."""
    fp = (fingerprint or '').upper()
    return ' '.join(fp[i:i + 4] for i in range(0, len(fp), 4))


def new_backup_folder(kind: str) -> str:
    """A new dated folder inside the backup folder, so no backup replaces another one."""
    ensure_private_directory(BACKUP_DIR)
    stamp = datetime.datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    folder = unique_path_in(BACKUP_DIR, f'{kind}_{stamp}')
    ensure_private_directory(folder)
    return folder


def backup_keys(selected_paths: list) -> dict:
    """Copy the selected key files (FSS3 .fss3key/.fss3pub and old RSA .pem keys), with
    their original names, to a new dated folder inside the backup folder."""
    keys_parent = os.path.normcase(os.path.realpath(KEYS_DIR))
    contents = {}
    for source in selected_paths:
        source = os.path.abspath(source)
        source_parent = os.path.normcase(os.path.realpath(os.path.dirname(source)))
        if source_parent != keys_parent or not source.lower().endswith(BACKUP_KEY_EXTS):
            raise CryptoError('You can back up only the keys stored in the keys folder of the '
                              'program.')
        contents[os.path.basename(source)] = read_limited(source, MAX_KEY_FILE_SIZE)
    if not contents:
        raise CryptoError('No keys were found or selected.')
    folder = new_backup_folder('keys')
    saved = []
    for name, data in contents.items():
        destination = os.path.join(folder, name)
        _write_atomic(destination, data)
        saved.append(destination)
    log_operation('BACKUP', folder, 'KEYS', 'SUCCESS',
                  additional=f'Backed up {len(saved)} key(s)')
    return {'files': saved, 'count': len(saved), 'directory': folder}


def read_private_key_file(path: str) -> dict:
    """Read a private key without unlocking it. Returns
    {'kind': 'fss3', 'data': bytes} for an FSS3 key, or
    {'kind': 'legacy', 'pem': str} for an old RSA key (opens FSS2 files only)."""
    try:
        data = read_limited(path, MAX_KEY_FILE_SIZE)
    except (OSError, ValueError) as e:
        raise CryptoError(f'Could not read the file: {e}')
    if fss3.detect_generation(data) == 'FSS3':
        try:
            container = fss3.container_from_text(data)
            info = fss3.inspect(container)
        except fss3.FSS3Error:
            raise CryptoError('This file is not a valid FSS3 private key.')
        if info.content_type != fss3.CONTENT_PRIVATE_KEY:
            raise CryptoError('This is an encrypted file, not a private key.')
        return {'kind': 'fss3', 'data': container}
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise CryptoError('This file is not a private key.')
    if fss3.PUBLIC_KEY_PEM_BEGIN in text:
        raise CryptoError('This is a public key. Choose your private key (.fss3key).')
    if not LEGACY_LOADED and '-----BEGIN' in text and 'PRIVATE KEY' in text:
        raise _legacy_unavailable(what='old RSA private key (.pem), used only for old FSS2 files')
    if LEGACY_LOADED and core.looks_like_private_key_pem(text):
        return {'kind': 'legacy', 'pem': text}
    raise CryptoError(('This file is not a private key. Check that you did not select the public '
                       'key.'))


def read_public_key_file(path: str):
    """Read and validate an FSS3 public key (.fss3pub text)."""
    try:
        data = read_limited(path, MAX_KEY_FILE_SIZE)
    except (OSError, ValueError) as e:
        raise CryptoError(f'Could not read the file: {e}')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        text = ''
    try:
        return fss3.public_key_from_text(text)
    except fss3.FSS3Error:
        pass
    if (fss3.detect_generation(data) == 'FSS3'
            or (LEGACY_LOADED and core.looks_like_private_key_pem(text))):
        raise CryptoError('This is not a public key. Choose the recipient’s public key (.fss3pub).')
    if 'PUBLIC KEY' in text:
        raise CryptoError('This is an old RSA public key. FSS3 needs the recipient’s new '
                          'FSS3 public key (.fss3pub).')
    raise CryptoError('This is not a valid FSS3 public key.')


def unlock_private_key(key_data: bytes, password: Optional[str]):
    if not password:
        raise CryptoError('Enter the password of your private key.')
    try:
        return fss3.load_private_key(key_data, password)
    except fss3.PrivateKeyPasswordError:
        # The key file is encrypted: without its password the reference is not known.
        log_operation('UNLOCK_KEY', '', 'FSS3-KEYS', 'FAILED',
                      error='Wrong private-key password', additional='unlock_private_key (gui)')
        raise CryptoError('Wrong password for this private key.')
    except fss3.FSS3Error as e:
        raise CryptoError(f'This private key cannot be used: {e}')


def export_public_key(private_path: str, password: Optional[str] = None) -> dict:
    """Write the FSS3 public key that belongs to a private key."""
    key_file = read_private_key_file(private_path)
    if key_file['kind'] != 'fss3':
        raise CryptoError('Old RSA keys open only FSS2 files and cannot be exported in FSS3.')
    private = unlock_private_key(key_file['data'], password)
    public_text = private.public_key.to_text()
    fingerprint = private.public_key.fingerprint()
    ensure_private_directory(BACKUP_DIR)
    keyname = os.path.splitext(os.path.basename(private_path))[0].replace('_private', '')
    filename = get_unique_filename(keyname + '_public_exported', 'fss3pub')
    destination = os.path.join(BACKUP_DIR, filename)
    _write_atomic(destination, public_text.encode('ascii'))
    log_operation('EXPORT', destination, 'FSS3-KEYS', 'SUCCESS', key_fingerprint=fingerprint,
                  additional='export_public_key (gui)')
    return {'data': public_text, 'path': destination, 'fingerprint': fingerprint}


KEY_FILE_SUFFIXES = ('_private.fss3key', '_public.fss3pub', '_private.pem', '_public.pem',
                     '_public_qr.png', '_info.txt')


def change_key_password(path: str, old_password: str, new_password: str,
                        password_kind: int = fss3.PASSWORD_FREE) -> dict:
    """Re-encrypt an FSS3 private-key file with a new password, in place."""
    key_file = read_private_key_file(path)
    if key_file['kind'] != 'fss3':
        raise CryptoError(('The password of an old RSA key cannot be changed here. These keys are '
                           'used only to open old FSS2 files.'))
    if not old_password:
        raise CryptoError('Enter the current password of the private key.')
    try:
        new_container = fss3.change_private_key_password(
            key_file['data'], old_password, new_password, password_kind)
    except fss3.PrivateKeyPasswordError:
        log_operation('CHANGE_PASSWORD', path, 'FSS3-KEYS', 'FAILED',
                      error='Wrong private-key password', additional='change_key_password (gui)')
        raise CryptoError('The current password is wrong.')
    except fss3.PasswordPolicyError as e:
        raise CryptoError(str(e))
    except fss3.FSS3Error as e:
        raise CryptoError(f'This private key cannot be used: {e}')
    # Safety check before replacing the file: the new file must open with the new password.
    private = fss3.load_private_key(new_container, new_password)
    _write_atomic(path, new_container)
    fingerprint = private.public_key.fingerprint()
    log_operation('CHANGE_PASSWORD', path, 'FSS3-KEYS', 'SUCCESS', key_fingerprint=fingerprint,
                  additional='change_key_password (gui)')
    return {'path': path, 'fingerprint': fingerprint}


# ---- contacts (3.3.9): public keys received from other people --------------------------------
# One file per contact, "<name>_<key reference>.fss3pub". The key inside the file is always what
# counts: it is read again each time and its reference must match the one in the file name.

CONTACT_FILE_RE = re.compile(r'^(.+)_([0-9A-F]{12})\.fss3pub$')
MAX_CONTACT_NAME = 60


def clean_contact_name(name: str) -> str:
    name = ' '.join((name or '').split())
    if not name:
        raise CryptoError('Enter a name for this contact.')
    name = output_basename(re.sub(r'[\\/]', '_', name))
    if len(name) > MAX_CONTACT_NAME:
        raise CryptoError(f'The name is too long. The limit is {MAX_CONTACT_NAME} characters.')
    return name


GENERIC_KEY_NAMES = frozenset({'', 'key', 'keys', 'public', 'public key', 'publickey', 'pubkey',
                              'received public key', 'fss3', 'fss3 key', 'fss3 public key',
                              'my key', 'mykey', 'my public key', 'download', 'file',
                              'attachment', 'untitled', 'unnamed', 'noname'})


def suggest_contact_name(path: str) -> str:
    """Name suggested for a received key, taken from its file name only (the key itself
    contains no name). Empty when the file name says nothing about its owner."""
    stem = os.path.splitext(output_basename(os.path.basename(path)))[0]
    stem = re.sub(r'(\s*\(\d+\)|\s+- (?:Copy|Copia))+$', '', stem)       # "name (1)", "name - Copy"
    stem = re.sub(r'(?i)_public(_exported.*)?$', '', stem)
    stem = re.sub(r'_[0-9A-Fa-f]{12}(_[0-9a-fA-F]{16})?$', '', stem)      # reference and token
    name = ' '.join(stem.split())
    if ' '.join(re.sub(r'[_\-.]+', ' ', name).split()).casefold() in GENERIC_KEY_NAMES:
        return ''
    return name[:MAX_CONTACT_NAME].strip()


def list_contacts(removed: bool = False) -> list:
    """Contacts sorted by name. 'problem' is empty for a usable contact."""
    folder = REMOVED_CONTACTS_DIR if removed else CONTACTS_DIR
    try:
        names = os.listdir(folder)
    except OSError:
        return []
    contacts = []
    for filename in names:
        path = os.path.join(folder, filename)
        if not filename.lower().endswith(KEY_PUBLIC_EXT) or not os.path.isfile(path):
            continue
        match = CONTACT_FILE_RE.match(filename)
        contact = {'path': path, 'name': match.group(1) if match else os.path.splitext(filename)[0],
                   'fingerprint': '', 'added': '', 'problem': ''}
        try:
            contact['added'] = datetime.datetime.fromtimestamp(
                os.path.getmtime(path)).strftime('%Y-%m-%d')
            contact['fingerprint'] = read_public_key_file(path).fingerprint()
            if match and match.group(2) != key_reference(contact['fingerprint']):
                contact['problem'] = ('The key in this file has changed since it was saved. '
                                      'Remove it and ask your contact for the key again.')
        except (CryptoError, OSError):
            contact['problem'] = 'This file does not contain a valid public key.'
        contacts.append(contact)
    return sorted(contacts, key=lambda c: (c['name'].casefold(), c['fingerprint']))


def is_own_public_key(fingerprint: str) -> bool:
    """True if this public key belongs to a key pair in the keys folder."""
    try:
        names = os.listdir(KEYS_DIR)
    except OSError:
        return False
    for filename in names:
        # The private key is enough: its file name carries the reference of the pair, so
        # the key is recognised even if the public key file was moved elsewhere.
        parts = _split_key_name(filename)
        if (parts and parts[2] == '_private' + KEY_PRIVATE_EXT
                and parts[1][1:13] == key_reference(fingerprint)):
            return True
        if filename.lower().endswith(KEY_PUBLIC_EXT):
            try:
                if read_public_key_file(os.path.join(KEYS_DIR, filename)).fingerprint() == fingerprint:
                    return True
            except CryptoError:
                continue
    return False


def contact_with_key(fingerprint: str) -> Optional[dict]:
    return next((c for c in list_contacts() if c['fingerprint'] == fingerprint
                 and not c['problem']), None)


def check_contact_file(path: str):
    """A key file chosen directly in the contacts folder follows the same rules as the list."""
    folder = os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(path))))
    if folder == os.path.normcase(os.path.realpath(REMOVED_CONTACTS_DIR)):
        raise CryptoError('This contact was removed. Restore it in Contacts before you use it.')
    if folder == os.path.normcase(os.path.realpath(CONTACTS_DIR)):
        for contact in list_contacts():
            if (os.path.normcase(os.path.basename(contact['path']))
                    == os.path.normcase(os.path.basename(path)) and contact['problem']):
                raise CryptoError(contact['problem'])


def contacts_named(name: str) -> list:
    return [c for c in list_contacts() if c['name'].casefold() == name.casefold()]


def _contact_filename(name: str, fingerprint: str) -> str:
    return f'{name}_{key_reference(fingerprint)}{KEY_PUBLIC_EXT}'


def add_contact(public_key, name: str) -> dict:
    """Save a received public key as a contact. The same key is never saved twice."""
    name = clean_contact_name(name)
    fingerprint = public_key.fingerprint()
    known = contact_with_key(fingerprint)
    if known:
        raise CryptoError(f'This key is already saved as {known["name"]}.')
    ensure_private_directory(CONTACTS_DIR)
    path = os.path.join(CONTACTS_DIR, _contact_filename(name, fingerprint))
    _write_atomic(path, public_key.to_text().encode('ascii'))
    log_operation('CONTACT_ADD', '', 'CONTACTS', 'SUCCESS', key_fingerprint=fingerprint,
                  additional='add_contact (gui)')
    return {'path': path, 'name': name, 'fingerprint': fingerprint}


def backup_contacts() -> dict:
    """Copy every valid contact to a new dated folder inside the backup folder, apart
    from the user's own keys. Existing backups are never changed."""
    contacts = [c for c in list_contacts() if not c['problem']]
    if not contacts:
        raise CryptoError('There are no contacts to back up.')
    folder = new_backup_folder('contacts')
    for contact in contacts:
        text = read_public_key_file(contact['path']).to_text()
        target = os.path.join(folder, _contact_filename(contact['name'], contact['fingerprint']))
        _write_atomic(target, text.encode('ascii'))
    log_operation('CONTACT_BACKUP', '', 'CONTACTS', 'SUCCESS',
                  additional=f'{len(contacts)} contact(s) (gui)')
    return {'folder': folder, 'count': len(contacts)}


def restore_contacts_backup(folder: str) -> dict:
    """Add the contacts of a backup that are missing. Saved contacts are never changed: a
    different key with the name of a saved contact is not added."""
    try:
        names = sorted(n for n in os.listdir(folder) if n.lower().endswith(KEY_PUBLIC_EXT))
    except OSError as e:
        raise CryptoError(f'Could not read the folder: {e}')
    if not names:
        raise CryptoError('This folder contains no contacts. Choose a contacts folder inside backup.')
    result = {'added': 0, 'known': 0, 'conflicts': [], 'invalid': 0}
    for filename in names:
        path = os.path.join(folder, filename)
        match = CONTACT_FILE_RE.match(filename)
        name = match.group(1) if match else suggest_contact_name(path)
        try:
            key = read_public_key_file(path)
            if not name or (match and match.group(2) != key_reference(key.fingerprint())):
                raise CryptoError('The key does not match its file name.')
            if contact_with_key(key.fingerprint()):
                result['known'] += 1
            elif contacts_named(name):
                result['conflicts'].append(name)
            else:
                add_contact(key, name)
                result['added'] += 1
        except CryptoError:
            result['invalid'] += 1
    return result


def rename_contact(contact: dict, new_name: str) -> str:
    new_name = clean_contact_name(new_name)
    if new_name == contact['name']:
        return new_name
    if any(c['path'] != contact['path'] for c in contacts_named(new_name)):
        raise CryptoError(f'Another contact is already named {new_name}.')
    target = os.path.join(CONTACTS_DIR, _contact_filename(new_name, contact['fingerprint']))
    reject_links(contact['path'])
    reject_links(target)
    os.rename(contact['path'], target)
    log_operation('CONTACT_RENAME', '', 'CONTACTS', 'SUCCESS',
                  key_fingerprint=contact['fingerprint'], additional='rename_contact (gui)')
    return new_name


def remove_contact(contact: dict):
    """Move a contact to the 'removed' folder: it can still be restored."""
    ensure_private_directory(REMOVED_CONTACTS_DIR)
    target = os.path.join(REMOVED_CONTACTS_DIR, os.path.basename(contact['path']))
    if contact['problem'] and os.path.lexists(target):
        target = unique_path_in(REMOVED_CONTACTS_DIR, os.path.basename(contact['path']))
    reject_links(contact['path'])
    reject_links(target)
    os.replace(contact['path'], target)    # same name and reference: it is the same key
    log_operation('CONTACT_REMOVE', '', 'CONTACTS', 'SUCCESS',
                  key_fingerprint=contact['fingerprint'], additional='remove_contact (gui)')


def restore_contact(contact: dict):
    known = contact_with_key(contact['fingerprint'])
    if known:
        raise CryptoError(f'This key is already in your contacts as {known["name"]}.')
    target = os.path.join(CONTACTS_DIR, os.path.basename(contact['path']))
    reject_links(contact['path'])
    reject_links(target)
    if os.path.lexists(target):
        raise CryptoError('A contact file with this name already exists.')
    os.rename(contact['path'], target)
    log_operation('CONTACT_RESTORE', '', 'CONTACTS', 'SUCCESS',
                  key_fingerprint=contact['fingerprint'], additional='restore_contact (gui)')


def delete_removed_contact(contact: dict):
    """Delete a contact for good. Only files in the 'removed' folder can be deleted."""
    path = os.path.abspath(contact['path'])
    if os.path.normcase(os.path.dirname(path)) != os.path.normcase(os.path.abspath(REMOVED_CONTACTS_DIR)):
        raise CryptoError('Only a removed contact can be deleted.')
    reject_links(path)
    os.unlink(path)
    log_operation('CONTACT_DELETE', '', 'CONTACTS', 'SUCCESS',
                  key_fingerprint=contact['fingerprint'], additional='delete_contact (gui)')


def _split_key_name(filename: str):
    """('name', '_FINGERPRINT_token', suffix) for files created by this app,
    or None when the file does not follow the app's naming."""
    for suffix in KEY_FILE_SUFFIXES:
        if filename.endswith(suffix):
            match = re.fullmatch(r'(.+)(_[0-9A-F]{12}_[0-9a-f]{16})', filename[:-len(suffix)])
            if match:
                return match.group(1), match.group(2), suffix
    return None


def rename_key(path: str, new_name: str) -> dict:
    """Give a key a new name. Files created together with it (private key,
    public key, QR image, information file) are renamed too, so they stay
    recognisable as one set. The content of the keys does not change."""
    new_name = sanitize_filename(new_name.strip())[:80]
    if not new_name:
        raise CryptoError('Enter a valid new name.')
    path = os.path.abspath(path)
    reject_links(path)
    if not os.path.isfile(path):
        raise CryptoError('Key file not found.')
    folder, filename = os.path.split(path)
    parts = _split_key_name(filename)
    if parts is None:
        # Not named by this app: rename only this file, keeping its extension.
        stem, extension = os.path.splitext(filename)
        plan = [(path, os.path.join(folder, new_name + extension))]
        old_name = stem
    else:
        old_name, middle, _ = parts
        plan = []
        for suffix in KEY_FILE_SUFFIXES:
            source = os.path.join(folder, old_name + middle + suffix)
            if os.path.isfile(source):
                plan.append((source, os.path.join(folder, new_name + middle + suffix)))
    for source, target in plan:
        if os.path.lexists(target) and os.path.normcase(source) != os.path.normcase(target):
            raise CryptoError(f'A file with the new name already exists: {os.path.basename(target)}')
    renamed = []
    for source, target in plan:
        reject_links(target)
        os.rename(source, target)
        renamed.append(target)
    info = next((t for t in renamed if t.endswith('_info.txt')), None)
    if info:
        try:
            text = read_limited(info, MAX_KEY_FILE_SIZE).decode('utf-8')
            text = re.sub(r'(?m)^Key name:( *).*$', lambda m: f'Key name:{m.group(1)}{new_name}', text)
            for source, target in plan:
                text = text.replace(os.path.basename(source), os.path.basename(target))
            _write_atomic(info, text.encode('utf-8'))
        except Exception:
            pass  # The information file is only a note; the keys are what matter.
    log_operation('RENAME_KEY', path, 'KEYS', 'SUCCESS', additional=f'{len(renamed)} file(s) (gui)')
    return {'files': renamed, 'old_name': old_name, 'new_name': new_name}


def get_audit_log() -> str:
    try:
        return read_limited(LOG_FILE, MAX_TEXT_SIZE).decode('utf-8', errors='replace')
    except FileNotFoundError:
        return 'No audit entries yet.'
    except (OSError, ValueError) as e:
        return f'Could not read the audit log: {e}'


class CryptoError(Exception):
    """A message that is always safe to show as-is in the UI."""


def _open_fss3(container: bytes, *, password: Optional[str], key_file: Optional[dict],
               key_password: Optional[str], operation: str, what: str):
    """Decrypt an FSS3 container. Returns (content_type, plaintext, fingerprint, label)."""
    info = fss3.inspect(container)
    if info.mode == fss3.MODE_PASSWORD:
        if not password:
            raise CryptoError(f'This {what} is protected with a password. Choose “Password” and '
                              'enter it.')
        secret, fingerprint, label = {'password': password}, None, 'FSS3-PASSWORD'
    else:
        if not key_file:
            raise CryptoError(f'This {what} was encrypted with a public key. Choose “Keys” and load '
                              'your private key.')
        if key_file['kind'] != 'fss3':
            raise CryptoError(f'This {what} uses the FSS3 format and an old RSA key cannot open it. '
                              'Load your FSS3 private key (.fss3key).')
        private = unlock_private_key(key_file['data'], key_password)
        secret, fingerprint, label = ({'private_key': private},
                                      private.public_key.fingerprint(), 'FSS3-KEYS')
    try:
        content_type, plaintext = fss3.decrypt(container, **secret)
    except fss3.WrongSecretError:
        log_operation(operation, '', label, 'FAILED', error='Wrong password or key',
                      additional=f'{operation.lower()} (gui)')
        if info.mode == fss3.MODE_PASSWORD:
            raise CryptoError('Wrong password.')
        raise CryptoError(f'This private key does not open this {what} because it was encrypted for '
                          'another key.\n'
                          f'The key you loaded has the reference {key_reference(fingerprint)}. If the name of the '
                          'encrypted file ends with a different reference, load the key with '
                          'that reference.')
    except fss3.DamagedDataError:
        log_operation(operation, '', label, 'FAILED', error='Damaged or altered data',
                      additional=f'{operation.lower()} (gui)')
        raise CryptoError(f'The {what} is damaged or has been altered.')
    except fss3.FSS3Error as e:
        raise CryptoError(str(e))
    return content_type, plaintext, fingerprint, label


def _encrypt_fss3(payload: bytes, content_type: int, method: str, password: Optional[str],
                  password_kind: int, public_key):
    """Returns (container, fingerprint, label)."""
    try:
        if method == 'aes':
            container = fss3.encrypt_with_password(payload, content_type, password or '',
                                                   password_kind)
            return container, None, 'FSS3-PASSWORD'
        if not isinstance(public_key, fss3.PublicKey):
            raise CryptoError('Load the recipient’s public key first.')
        container = fss3.encrypt_with_public_key(payload, content_type, public_key)
        return container, public_key.fingerprint(), 'FSS3-KEYS'
    except fss3.PasswordPolicyError as e:
        raise CryptoError(str(e))
    except fss3.FSS3Error as e:
        raise CryptoError(f'Encryption failed: {e}')


def encrypt_file(filepath: str, method: str, *, password: Optional[str] = None,
                 password_kind: int = fss3.PASSWORD_FREE, public_key=None,
                 reference_in_name: bool = True) -> dict:
    if not os.path.exists(filepath):
        raise CryptoError('File not found.')
    size = os.path.getsize(filepath)
    if size == 0:
        raise CryptoError('File is empty.')
    if size > MAX_FILE_SIZE:
        raise CryptoError(f'The file is too large. The limit is {format_size(MAX_FILE_SIZE)}.')
    try:
        check_available_memory(size)
    except ValueError as e:
        raise CryptoError(str(e))

    data = read_limited(filepath, MAX_FILE_SIZE)
    original_filename = output_basename(os.path.basename(filepath))
    if len(original_filename.encode('utf-8')) > fss3.MAX_FILE_NAME_BYTES:
        raise CryptoError(('The file name is too long. The limit is 255 bytes. Rename the file '
                           'and try again.'))
    payload = fss3.pack_file(original_filename, data)
    container, fingerprint, label = _encrypt_fss3(payload, fss3.CONTENT_FILE, method,
                                                  password, password_kind, public_key)
    stamp = datetime.datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    marker = (fingerprint or '') if reference_in_name else ''
    suggested = suggest_output_path(f'{original_filename}_{stamp}', 'fss3', marker)
    base64_path = suggest_output_path(f'{original_filename}_{stamp}', 'fss3.b64', marker)
    return {'data': container, 'suggested_path': suggested, 'fingerprint': fingerprint,
            'base64_path': base64_path,
            'audit': {'operation': 'ENCRYPT', 'method': label,
                      'key_fingerprint': fingerprint or '', 'additional': 'encrypt_file (gui)'}}


def decrypt_file(filepath: str, method: str, *, password: Optional[str] = None,
                 key_file: Optional[dict] = None, key_password: Optional[str] = None) -> dict:
    if not os.path.exists(filepath):
        raise CryptoError('File not found.')
    if filepath.lower().endswith(EMAIL_EXTS):
        raise CryptoError('This is an email. Open it in Decrypt.')
    try:
        check_available_memory(os.path.getsize(filepath))
        raw = read_limited(filepath, MAX_ENCODED_SIZE)
    except Exception as e:
        raise CryptoError(f'Could not read the file: {e}')

    if fss3.detect_generation(raw) == 'FSS3':
        try:
            container = fss3.container_from_text(raw)
            info = fss3.inspect(container)
        except fss3.FSS3Error as e:
            raise CryptoError(f'Could not read the file: {e}')
        if info.content_type == fss3.CONTENT_TEXT:
            raise CryptoError('This is an encrypted text and not a file. Open it in Decrypt.')
        if info.content_type == fss3.CONTENT_MESSAGE:
            raise CryptoError('This is an encrypted message. Open it in Decrypt.')
        if info.content_type == fss3.CONTENT_PRIVATE_KEY:
            raise CryptoError('This is a private key file and not an encrypted file.')
        content_type, plaintext, fingerprint, label = _open_fss3(
            container, password=password, key_file=key_file, key_password=key_password,
            operation='DECRYPT', what='file')
        extra_outputs = []
        if content_type == fss3.CONTENT_PUBLIC_KEY:
            name = 'received_public_key.fss3pub'
            data = fss3.public_key_from_bytes(plaintext).to_text().encode('ascii')
        elif content_type == fss3.CONTENT_MESSAGE:
            # A message: the text goes in "<name>_message.txt", every attachment beside it.
            text, attachments = fss3.unpack_message(plaintext)
            outputs = list(attachments)
            if text.strip():
                stem = os.path.splitext(os.path.basename(filepath))[0] or 'message'
                outputs.insert(0, (f'{stem}_message.txt', text.encode('utf-8')))
            name, data = outputs[0]
            name = output_basename(name)
            extra_outputs = [(output_basename(n), d) for n, d in outputs[1:]]
        else:
            # Engine 2.0.2: safe name (no folders, no reserved names) and the content as a
            # read-only view on the decrypted bytes, so a large file is not held twice.
            name, data = fss3.unpack_file(plaintext)
            name = output_basename(name)      # second, independent layer
        suggested = suggest_output_path(name)     # decrypted: no key reference in the name
        return {'data': data, 'suggested_path': suggested, 'fingerprint': fingerprint,
                'extra_outputs': extra_outputs,
                'audit': {'operation': 'DECRYPT', 'method': label,
                          'key_fingerprint': fingerprint or '',
                          'additional': 'decrypt_file (gui)'}}
    return _decrypt_legacy_file(raw, filepath, method, password, key_file, key_password)


def _decrypt_legacy_file(raw: bytes, filepath: str, method: str, password, key_file,
                         key_password) -> dict:
    """Old FSS1/FSS2 files: read-only, through the legacy engine."""
    if not LEGACY_LOADED:
        raise _legacy_unavailable(raw, 'file')
    try:
        encrypted_data = core.decode_container(raw)
    except Exception as e:
        raise CryptoError(f'This is not an encrypted file created by this suite ({e}).')
    fmt = core.detect_payload_format(encrypted_data, filepath) or method
    if fmt == 'aes':
        if not password:
            raise CryptoError('This old FSS file is protected with a password. Choose “Password” '
                              'and enter it.')
        try:
            plaintext, stored_hash = core.aes_decrypt_with_hash(encrypted_data, password)
        except ValueError:
            log_operation('DECRYPT', filepath, 'FSS2-AES', 'FAILED',
                          error='Wrong password or damaged data', additional='decrypt_file (gui)')
            raise CryptoError('The password is wrong or the file is damaged.')
        if not core.verify_hash_constant_time(stored_hash, hashlib.sha256(plaintext).hexdigest()):
            raise CryptoError('The integrity check failed. The file may be damaged.')
        original_name, plaintext = core.recover_file_payload(plaintext, encrypted_data, filepath)
        return {'data': plaintext, 'suggested_path': suggest_output_path(original_name),
                'fingerprint': None,
                'audit': {'operation': 'DECRYPT', 'method': 'FSS2-AES',
                          'additional': 'decrypt_file legacy (gui)'}}
    if not key_file:
        raise CryptoError('This old FSS file was encrypted with RSA. Choose “Keys” and load your '
                          'old RSA private key (.pem).')
    if key_file['kind'] != 'legacy':
        raise CryptoError('This old FSS file was encrypted with RSA and an FSS3 key cannot open '
                          'it. Load your old RSA private key (.pem).')
    private_key_pem = key_file['pem']
    try:
        plaintext, stored_hash = core.rsa_decrypt_hybrid_with_hash(
            encrypted_data, private_key_pem, key_password or None, filepath)
    except core.KeyFormatError as e:
        log_operation('DECRYPT', filepath, 'FSS2-RSA', 'FAILED',
                      error='Key problem: ' + str(e), additional='decrypt_file (gui)')
        raise CryptoError(str(e))
    except ValueError:
        log_operation('DECRYPT', filepath, 'FSS2-RSA', 'FAILED',
                      error='Wrong key or damaged data', additional='decrypt_file (gui)')
        raise CryptoError('This private key does not match the file, or the file is damaged.')
    if not core.verify_hash_constant_time(stored_hash, hashlib.sha256(plaintext).hexdigest()):
        raise CryptoError(('The integrity check failed. The file may be damaged or the key may be '
                           'wrong.'))
    fingerprint = core.calculate_key_fingerprint(private_key_pem, is_public=False,
                                                 key_password=key_password or None)
    original_name, plaintext = core.recover_file_payload(plaintext, encrypted_data, filepath)
    return {'data': plaintext,
            'suggested_path': suggest_output_path(original_name),
            'fingerprint': fingerprint,
            'audit': {'operation': 'DECRYPT', 'method': 'FSS2-RSA', 'key_fingerprint': fingerprint,
                      'additional': 'decrypt_file legacy (gui)'}}


def encrypt_text(text: str, method: str, *, password: Optional[str] = None,
                 password_kind: int = fss3.PASSWORD_FREE, public_key=None) -> dict:
    data = text.encode('utf-8')
    if not data:
        raise CryptoError('Enter the text to encrypt.')
    if len(data) > MAX_TEXT_SIZE:
        raise CryptoError(f'The text is too large. The limit is {format_size(MAX_TEXT_SIZE)}.')
    container, fingerprint, _ = _encrypt_fss3(data, fss3.CONTENT_TEXT, method, password,
                                              password_kind, public_key)
    armored = fss3.container_to_armor(container)
    path = suggest_text_path('fss3.txt')
    return {'display': armored, 'data': armored.encode('ascii'),
            'suggested_path': path, 'fingerprint': fingerprint}


RISKY_EXTENSIONS = frozenset({
    'apk', 'apks', 'xapk', 'exe', 'msi', 'bat', 'cmd', 'com', 'scr', 'pif', 'cpl', 'jar', 'js',
    'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'ps1', 'psm1', 'sh', 'bash', 'py', 'pl', 'rb', 'lnk', 'url',
    'hta', 'reg', 'dll', 'iso', 'img', 'vhd', 'vhdx', 'dmg', 'app', 'pkg', 'deb', 'rpm', 'docm',
    'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppsm', 'html', 'htm', 'svg', 'zip', 'rar', '7z'})


def is_risky_file(name: str) -> bool:
    """Files that can contain a program, a script or macros (or have no extension)."""
    extension = os.path.splitext(name)[1].lower().lstrip('.')
    return not extension or extension in RISKY_EXTENSIONS


def encrypt_message(text: str, attachment_paths: list, method: str, *,
                    password: Optional[str] = None, password_kind: int = fss3.PASSWORD_FREE,
                    public_key=None, reference_in_name: bool = True) -> dict:
    """Text + 1-5 files in one FSS3 container (content type 'message'), saved as a
    .fss3 file in the 'encrypted' folder: it is sent as an e-mail attachment."""
    paths = list(attachment_paths)
    if not paths:
        raise CryptoError('Add at least one file, or encrypt the text on its own.')
    if len(paths) > fss3.MAX_MESSAGE_ATTACHMENTS:
        raise CryptoError(f'You can add up to {fss3.MAX_MESSAGE_ATTACHMENTS} files.')
    if len(text.encode('utf-8')) > MAX_TEXT_SIZE:
        raise CryptoError(f'The text is too large. The limit is {format_size(MAX_TEXT_SIZE)}.')
    total = 0
    for path in paths:
        if not os.path.isfile(path):
            raise CryptoError(f'The attached file was not found: {os.path.basename(path)}')
        total += os.path.getsize(path)
    if total > MAX_FILE_SIZE:
        raise CryptoError(f'The attached files are too large. The total limit is {format_size(MAX_FILE_SIZE)}.')
    try:
        check_available_memory(total)
    except ValueError as e:
        raise CryptoError(str(e))
    files = []
    for path in paths:
        name = output_basename(os.path.basename(path))
        if len(name.encode('utf-8')) > fss3.MAX_FILE_NAME_BYTES:
            raise CryptoError(f'This file name is too long. The limit is 255 bytes. {name}')
        try:
            files.append((name, read_limited(path, MAX_FILE_SIZE)))
        except (OSError, ValueError) as e:
            raise CryptoError(f'Could not read {name}: {e}')
    try:
        payload = fss3.pack_message(text, files)
    except fss3.FSS3Error as e:
        raise CryptoError(str(e))
    del files
    container, fingerprint, label = _encrypt_fss3(payload, fss3.CONTENT_MESSAGE, method,
                                                  password, password_kind, public_key)
    del payload
    stamp = datetime.datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    path = suggest_output_path(f'message_{stamp}', 'fss3',
                               (fingerprint or '') if reference_in_name else '')
    try:
        _write_atomic(path, container)
    except Exception as e:
        log_operation('ENCRYPT_MESSAGE', path, label, 'FAILED', error='Output write failed',
                      additional='encrypt_message (gui)', key_fingerprint=fingerprint or '')
        raise CryptoError(f'Could not save the encrypted message: {e}')
    log_operation('ENCRYPT_MESSAGE', path, label, 'SUCCESS', key_fingerprint=fingerprint or '',
                  additional=f'encrypt_message (gui), {len(paths)} attachment(s)')
    names = [os.path.basename(p) for p in paths]
    display = ('Encrypted message saved in one file.\n' + path + '\n\n'
               + ('It contains your text and ' if text.strip() else 'It contains ')
               + f'{len(names)} attached file' + ('s' if len(names) > 1 else '') + ': '
               + ', '.join(names) + '.\n\n'
                                    'Attach the .fss3 file to your email. The recipient opens it '
                                    'in the Decrypt page of File Secure Suite.')
    return {'display': display, 'data': None, 'suggested_path': path, 'saved_path': path,
            'fingerprint': fingerprint, 'message': True, 'size': len(container)}


def encrypt_single_file(path: str, method: str, *, password: Optional[str] = None,
                        password_kind: int = fss3.PASSWORD_FREE, public_key=None,
                        text: str = '', reference_in_name: bool = True) -> dict:
    """Encrypt page with one file and no text: a normal FSS3 file container,
    saved as .fss3 in the 'encrypted' folder (same as Multi Files would make)."""
    result = encrypt_file(path, method, password=password, password_kind=password_kind,
                          public_key=public_key, reference_in_name=reference_in_name)
    saved = result['suggested_path']
    audit = result['audit']
    try:
        _write_atomic(saved, result['data'])
    except Exception as e:
        log_operation('ENCRYPT', saved, audit['method'], 'FAILED', error='Output write failed',
                      additional='encrypt_single_file (gui)',
                      key_fingerprint=audit.get('key_fingerprint', ''))
        raise CryptoError(f'Could not save the encrypted file: {e}')
    log_operation('ENCRYPT', saved, audit['method'], 'SUCCESS',
                  key_fingerprint=audit.get('key_fingerprint', ''),
                  additional='encrypt_single_file (gui)')
    display = ('Encrypted file saved.\n' + saved + '\n\nIt contains ' + os.path.basename(path)
               + '.\n\n'
                 'Attach the .fss3 file to your email or keep it in your archive. The recipient '
                 'opens it in the Decrypt page of File Secure Suite.')
    return {'display': display, 'data': None, 'suggested_path': saved, 'saved_path': saved,
            'fingerprint': result.get('fingerprint'), 'message': True,
            'size': len(result['data'])}


def unique_path_in(folder: str, name: str) -> str:
    """A path for `name` inside `folder` that does not exist yet ('name (1).ext'...)."""
    name = output_basename(name)
    stem, suffix = os.path.splitext(name)
    for number in range(10000):
        candidate = os.path.join(folder, f'{stem} ({number}){suffix}' if number else name)
        if not os.path.lexists(candidate):
            return candidate
    raise CryptoError('Too many files with the same name in this folder.')


def classify_encrypted_path(path: str):
    """What the Decrypt page should do with a file: ('text', text for the box)
    for an encrypted text, ('file', mode or None) for anything
    that must be decrypted as a file (an FSS3 file or message, old FSS2 files)."""
    lower = path.lower()
    try:
        with open(path, 'rb') as f:
            head = f.read(8)
    except OSError as e:
        raise CryptoError(f'Could not read the file: {e}')
    if head[:4] == b'FSS3' and len(head) == 8:
        if head[7] == fss3.CONTENT_PRIVATE_KEY:
            raise CryptoError('This is a private key file and not an encrypted message.')
        return 'file', head[5]
    if lower.endswith(TEXT_FILE_EXTS):
        small = os.path.getsize(path) <= 4 * ((MAX_TEXT_SIZE + 8192 + 2) // 3) * 11 // 10
        if small:
            raw = read_limited(path, 4 * ((MAX_TEXT_SIZE + 8192 + 2) // 3) * 11 // 10)
            text = raw.decode('utf-8', errors='replace')
            if fss3.detect_generation(text) == 'FSS3':
                try:
                    container = fss3.container_from_text(text)
                    info = fss3.inspect(container)
                except fss3.FSS3Error as e:
                    raise CryptoError(f'No valid encrypted text was found in this file: {e}')
                if info.content_type == fss3.CONTENT_PRIVATE_KEY:
                    raise CryptoError('This is a private key file and not an encrypted message.')
                if info.content_type in (fss3.CONTENT_TEXT, fss3.CONTENT_PUBLIC_KEY):
                    return 'text', fss3.container_to_armor(container)
                return 'file', info.mode
            return 'text', load_encrypted_text_file(path)
    return 'file', None


def _text_result(container: bytes, password, key_file, key_password) -> dict:
    """Decrypt an FSS3 container for the Text panel: a text, a public key or a
    message with attachments (kept in memory until the user saves them)."""
    try:
        info = fss3.inspect(container)
    except fss3.FSS3Error as e:
        raise CryptoError(f'Invalid encrypted text: {e}')
    if info.content_type == fss3.CONTENT_PRIVATE_KEY:
        raise CryptoError('This is a private key file and not an encrypted message.')
    content_type, plaintext, fingerprint, label = _open_fss3(
        container, password=password, key_file=key_file, key_password=key_password,
        operation='DECRYPT_TEXT', what='text')
    attachments = []
    if content_type == fss3.CONTENT_PUBLIC_KEY:
        decoded = fss3.public_key_from_bytes(plaintext).to_text()
        plaintext = decoded.encode('ascii')
    elif content_type == fss3.CONTENT_MESSAGE:
        decoded, attachments = fss3.unpack_message(plaintext)
        plaintext = decoded.encode('utf-8')
    elif content_type == fss3.CONTENT_FILE:
        name, data = fss3.unpack_file(plaintext)
        attachments = [(output_basename(name), data)]
        decoded, plaintext = '', b''
    else:
        decoded = plaintext.decode('utf-8')
    log_operation('DECRYPT_TEXT', '', label, 'SUCCESS', key_fingerprint=fingerprint or '',
                  additional='decrypt_text (gui)'
                  + (f', {len(attachments)} attachment(s)' if attachments else ''))
    return {'display': decoded, 'data': plaintext, 'suggested_path': suggest_text_path(),
            'fingerprint': fingerprint, 'attachments': attachments}


def read_fss3_header(path: str):
    """(mode, content type) from the first bytes of a binary .fss3 file, without
    reading it all. Raises CryptoError if it is not an FSS3 container."""
    try:
        with open(path, 'rb') as f:
            head = f.read(8)
    except OSError as e:
        raise CryptoError(f'Could not read the file: {e}')
    if len(head) < 8 or head[:4] != b'FSS3':
        raise CryptoError('This is not an FSS3 encrypted file.')
    return head[5], head[7]


def decrypt_message_file(path: str, method: str = 'aes', *, password: Optional[str] = None,
                         key_file: Optional[dict] = None,
                         key_password: Optional[str] = None,
                         content: Optional[bytes] = None) -> dict:
    """Decrypt a .fss3 file loaded in the Text panel (a message with attachments,
    or an encrypted text saved as a file). `content` is an attachment taken from an
    e-mail: it is already in memory and `path` is only its name."""
    if content is None and not os.path.isfile(path):
        raise CryptoError('File not found.')
    try:
        check_available_memory(os.path.getsize(path) if content is None else len(content))
        raw = read_limited(path, MAX_ENCODED_SIZE) if content is None else content
    except Exception as e:
        raise CryptoError(f'Could not read the file: {e}')
    if fss3.detect_generation(raw) != 'FSS3':
        # Old FSS1/FSS2 file: decrypted by the legacy engine, shown like an attachment.
        result = _decrypt_legacy_file(raw, path, method, password, key_file, key_password)
        name = os.path.basename(result['suggested_path'])
        audit = result.get('audit') or {}
        if audit:
            log_operation(audit['operation'], path, audit['method'], 'SUCCESS',
                          key_fingerprint=audit.get('key_fingerprint', ''),
                          additional='decrypt_page legacy (gui)')
        return {'display': '', 'data': b'', 'suggested_path': suggest_text_path(),
                'fingerprint': result.get('fingerprint'), 'attachments': [(name, result['data'])]}
    try:
        container = fss3.container_from_text(raw)
    except fss3.FSS3Error as e:
        raise CryptoError(f'Could not read the file: {e}')
    except Exception as e:
        raise CryptoError(f'Could not read the file: {e}')
    return _text_result(container, password, key_file, key_password)


def decrypt_text(text: str, method: str, *, password: Optional[str] = None,
                 key_file: Optional[dict] = None, key_password: Optional[str] = None) -> dict:
    if not text.strip():
        raise CryptoError('Paste the encrypted text to decrypt.')
    if fss3.detect_generation(text) == 'FSS3':
        try:
            container = fss3.container_from_text(text)
            info = fss3.inspect(container)
        except fss3.FSS3Error as e:
            raise CryptoError(f'Invalid encrypted text: {e}')
        return _text_result(container, password, key_file, key_password)
    try:
        eco = eco_parse(text, allow_fss2=True)   # SonarLink packets or a QRVaultLink QR text
    except EcoTextError as e:
        raise CryptoError(str(e))
    if eco is not None:
        if 'container' not in eco:
            raise CryptoError(f'This {eco["source"]} content is not encrypted. There is nothing to decrypt.')
        if eco['container'][:4] == b'FSS2':      # made by an older SonarLink / QRVaultLink
            return _decrypt_legacy_text(base64.b64encode(eco['container']), method, password, key_file,
                                        key_password)
        try:
            fss3.inspect(eco['container'])
        except fss3.FSS3Error as e:
            raise CryptoError(f'Invalid encrypted data from {eco["source"]}: {e}')
        return _text_result(eco['container'], password, key_file, key_password)
    try:
        raw = text.strip().encode('ascii')
    except UnicodeEncodeError:
        raise CryptoError('No encrypted text was found. Paste the FSS3 block or the Base64 text.')
    return _decrypt_legacy_text(raw, method, password, key_file, key_password)


def _decrypt_legacy_text(raw: bytes, method: str, password, key_file, key_password) -> dict:
    if not LEGACY_LOADED:
        raise _legacy_unavailable(raw, 'encrypted text')
    try:
        encrypted = core.decode_container(raw)
    except ValueError as e:
        raise CryptoError(f'Invalid encrypted text: {e}')
    if encrypted.startswith(b'FSS2') and encrypted[6] == 1:
        raise CryptoError('This Base64 text contains an old encrypted file. Save it as a .b64 '
                          'file and open it in Decrypt or in Multi Files.')
    fmt = core.detect_payload_format(encrypted) or method
    fingerprint = None
    if fmt == 'aes':
        if not password:
            raise CryptoError('Enter the password.')
        try:
            plaintext, stored_hash = core.aes_decrypt_with_hash(encrypted, password)
        except ValueError:
            log_operation('DECRYPT_TEXT', '', 'FSS2-AES', 'FAILED',
                          error='Wrong password or damaged data', additional='decrypt_text (gui)')
            raise CryptoError('The password is wrong or the encrypted text is damaged.')
    else:
        if not key_file or key_file['kind'] != 'legacy':
            raise CryptoError('This old text was encrypted with RSA. Load your old RSA private '
                              'key (.pem) under “Keys”.')
        try:
            plaintext, stored_hash = core.rsa_decrypt_hybrid_with_hash(
                encrypted, key_file['pem'], key_password or None)
        except core.KeyFormatError as e:
            log_operation('DECRYPT_TEXT', '', 'FSS2-RSA', 'FAILED',
                          error='Key problem: ' + str(e), additional='decrypt_text (gui)')
            raise CryptoError(str(e))
        except ValueError:
            log_operation('DECRYPT_TEXT', '', 'FSS2-RSA', 'FAILED',
                          error='Wrong key or damaged data', additional='decrypt_text (gui)')
            raise CryptoError('This private key does not match the text, or the text is damaged.')
        fingerprint = core.calculate_key_fingerprint(
            key_file['pem'], is_public=False, key_password=key_password or None)
    if not core.verify_hash_constant_time(stored_hash, hashlib.sha256(plaintext).hexdigest()):
        raise CryptoError('The integrity check failed. The text may be damaged.')
    try:
        decoded = plaintext.decode('utf-8')
    except UnicodeDecodeError:
        raise CryptoError('The decrypted content is not valid UTF-8 text.')
    log_operation('DECRYPT_TEXT', '', 'FSS2-AES' if fmt == 'aes' else 'FSS2-RSA', 'SUCCESS',
                  key_fingerprint=fingerprint or '', additional='decrypt_text legacy (gui)')
    return {'display': decoded, 'data': plaintext, 'suggested_path': suggest_text_path(),
            'fingerprint': fingerprint}


MAX_EML_SIZE = 32 * 1024 * 1024
TEXT_FILE_EXTS = ('.txt', '.b64', '.asc')


EMAIL_EXTS = ('.eml', '.msg')


def _html_to_text(content: str) -> str:
    import html as html_lib
    content = re.sub(r'(?i)<br\s*/?>|</p>|</div>', '\n', content)
    return html_lib.unescape(re.sub(r'<[^>]+>', '', content))


def read_eml(data: bytes) -> tuple:
    """(readable text, [(attachment name, bytes)]) of a standard e-mail (.eml). The
    plain-text parts come first, then the HTML parts without tags."""
    import email
    from email import policy
    plain, rich, attachments = [], [], []
    for part in email.message_from_bytes(data, policy=policy.default).walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type()
        filename = part.get_filename() or ''
        if filename or not content_type.startswith('text/'):
            attachments.append((filename, part.get_payload(decode=True) or b''))
        if not (content_type.startswith('text/')
                or filename.lower().endswith(TEXT_FILE_EXTS)):
            continue
        try:
            content = part.get_content()
        except Exception:
            content = part.get_payload(decode=True) or b''
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='replace')
        if content_type == 'text/html':
            rich.append(_html_to_text(content))
        else:
            plain.append(content)
    return '\n'.join(plain + rich), attachments


MAX_MSG_DEPTH = 5


class _CompoundFile:
    """Minimal read-only reader of the Microsoft compound file format, used only for
    Outlook .msg files. Every chain, size and count read from the file is checked, so a
    damaged or malicious file raises ValueError and can never loop or use extra memory."""

    END, FREE = 0xFFFFFFFE, 0xFFFFFFFF

    def __init__(self, data: bytes):
        if len(data) < 512 or data[:8] != b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
            raise ValueError('not an Outlook message')
        self.data = data
        sector_shift, mini_shift = struct.unpack_from('<HH', data, 30)
        if sector_shift not in (9, 12) or mini_shift != 6:
            raise ValueError('unsupported structure')
        self.sector = 1 << sector_shift
        (first_directory, _, self.cutoff, first_minifat, _, first_difat,
         _) = struct.unpack_from('<IIIIIII', data, 48)
        if self.cutoff != 4096:
            raise ValueError('unsupported structure')
        self.count = len(data) // self.sector               # no chain can be longer than this
        self.budget = 4 * len(data) + 65536                # total bytes that can be read
        numbers = list(struct.unpack_from('<109I', data, 76))
        entries, position, seen = self.sector // 4, first_difat, set()
        while position < self.END - 2:
            if position in seen or len(seen) > self.count:
                raise ValueError('damaged structure')
            seen.add(position)
            values = struct.unpack(f'<{entries}I', self._sector(position))
            numbers.extend(values[:-1])
            position = values[-1]
        table = [n for n in numbers if n < self.END - 2]
        if len(table) > 2 * self.count // entries + 16 or len(set(table)) != len(table):
            raise ValueError('damaged structure')
        self.fat = [v for n in table for v in struct.unpack(f'<{entries}I', self._sector(n))]
        minifat = self._chain(first_minifat)
        self.minifat = list(struct.unpack(f'<{len(minifat) // 4}I', minifat))
        directory = self._chain(first_directory)
        self.entries = []
        for offset in range(0, len(directory) - 127, 128):
            entry = directory[offset:offset + 128]
            length, kind = struct.unpack_from('<H', entry, 64)[0], entry[66]
            left, right, child = struct.unpack_from('<III', entry, 68)
            start, size = struct.unpack_from('<IQ', entry, 116)
            if self.sector == 512:
                size &= 0xFFFFFFFF
            name = entry[:max(0, min(length, 64) - 2)].decode('utf-16-le', errors='replace')
            self.entries.append((name, kind, left, right, child, start, size))
        if not self.entries or self.entries[0][1] != 5:
            raise ValueError('damaged structure')
        self.ministream = self._chain(self.entries[0][5])

    def _sector(self, number: int) -> bytes:
        offset = (number + 1) * self.sector
        block = self.data[offset:offset + self.sector]
        if not block:
            raise ValueError('damaged structure')
        return block.ljust(self.sector, b'\0')             # the last sector can be short

    def _chain(self, start: int) -> bytes:
        parts, number = [], start
        while number < self.END - 2:
            if number >= len(self.fat) or len(parts) > self.count:
                raise ValueError('damaged structure')
            self.budget -= self.sector
            if self.budget < 0:
                raise ValueError('damaged structure')
            parts.append(self._sector(number))
            number = self.fat[number]
        return b''.join(parts)

    def children(self, index: int) -> dict:
        """{lower-case name: entry number} of a folder."""
        found, pending, seen = {}, [self.entries[index][4]], set()
        while pending:
            number = pending.pop()
            if number == self.FREE:
                continue
            if number in seen or number >= len(self.entries):
                raise ValueError('damaged structure')
            seen.add(number)
            name, _, left, right, _, _, _ = self.entries[number]
            found[name.lower()] = number
            pending += [left, right]
        return found

    def stream(self, index: int) -> bytes:
        _, kind, _, _, _, start, size = self.entries[index]
        if kind != 2 or size > len(self.data):
            raise ValueError('damaged structure')
        if size == 0:
            return b''
        if size >= self.cutoff:
            content = self._chain(start)
        else:
            parts, number = [], start
            while number < self.END - 2:
                if number >= len(self.minifat) or len(parts) > size // 64:
                    raise ValueError('damaged structure')
                parts.append(self.ministream[number * 64:number * 64 + 64])
                number = self.minifat[number]
            content = b''.join(parts)
        if len(content) < size:
            raise ValueError('damaged structure')
        return content[:size]


def read_msg(data: bytes) -> tuple:
    """Like read_eml, for an e-mail saved by Outlook (.msg). E-mails attached to the
    e-mail are read too."""
    compound = _CompoundFile(data)
    texts, attachments = [], []

    def value(folder: dict, code: str) -> str:
        if f'__substg1.0_{code}001f' in folder:
            return compound.stream(folder[f'__substg1.0_{code}001f']).decode('utf-16-le', errors='replace')
        if f'__substg1.0_{code}001e' in folder:
            return compound.stream(folder[f'__substg1.0_{code}001e']).decode('cp1252', errors='replace')
        return ''

    def read_message(index: int, depth: int):
        folder = compound.children(index)
        texts.append(value(folder, '1000'))
        html = value(folder, '1013')
        if '__substg1.0_10130102' in folder:
            html = compound.stream(folder['__substg1.0_10130102']).decode('utf-8', errors='replace')
        texts.append(_html_to_text(html))
        for name, number in sorted(folder.items()):
            if not name.startswith('__attach_version1.0_'):
                continue
            item = compound.children(number)
            if '__substg1.0_37010102' in item:
                filename = (value(item, '3707') or value(item, '3704')).rstrip('\0')
                content = compound.stream(item['__substg1.0_37010102'])
                attachments.append((filename, content))
                if filename.lower().endswith(TEXT_FILE_EXTS):
                    texts.append(content.decode('utf-8', errors='replace'))
            elif '__substg1.0_3701000d' in item and depth < MAX_MSG_DEPTH:
                read_message(item['__substg1.0_3701000d'], depth + 1)

    read_message(0, 0)
    return '\n'.join(texts), attachments


def encrypted_blocks(text: str) -> tuple:
    """(valid FSS3 blocks of a text in order, without repeated copies, last problem)."""
    items, problem = [], ''
    for block in text.split(fss3.MESSAGE_BEGIN)[1:]:
        try:
            container = fss3.container_from_text(fss3.MESSAGE_BEGIN + block)
            info = fss3.inspect(container)
        except fss3.FSS3Error as e:
            problem = str(e)
            continue
        is_file = info.content_type == fss3.CONTENT_FILE
        if all(item['data'] != container for item in items):
            items.append({'kind': 'file' if is_file else 'text', 'data': container,
                          'name': 'encrypted_file.fss3' if is_file else '', 'mode': info.mode})
    return items, problem


def find_encrypted_in_email(path: str) -> list:
    """Everything encrypted inside an e-mail (.eml or Outlook .msg), kept in memory: the
    FSS3 blocks of its text, then its encrypted attachments. The same content found twice
    is listed once. Each item is
    {'kind': 'text' or 'file', 'name', 'data': bytes, 'mode': FSS3 mode or None}."""
    try:
        if os.path.getsize(path) > MAX_EML_SIZE:
            raise CryptoError(f'This email is too large. The limit is {format_size(MAX_EML_SIZE)}. Save '
                              'the encrypted attachment and load that file.')
        raw = read_limited(path, MAX_EML_SIZE)
    except (OSError, ValueError) as e:
        raise CryptoError(f'Could not read the file: {e}')
    try:
        text, attachments = (read_msg if path.lower().endswith('.msg') else read_eml)(raw)
    except Exception as e:
        raise CryptoError(f'Could not read this email ({e}). Save the encrypted attachment and load '
                          'it, or paste the text of the email.')
    items, problem = encrypted_blocks(text)
    attachments = [(output_basename(name or 'encrypted_attachment.fss3'), data)
                   for name, data in attachments]

    def add(kind, name, data, mode):
        if all(item['data'] != data for item in items):
            items.append({'kind': kind, 'name': name, 'data': data, 'mode': mode})

    for name, data in attachments:
        is_text = name.lower().endswith(TEXT_FILE_EXTS)
        if is_text and fss3.MESSAGE_BEGIN.encode('ascii') in data:
            continue                                   # already found as a block of text
        if data[:4] not in (b'FSS3', b'FSS2', b'FSS1') and not is_text:
            continue
        generation = fss3.detect_generation(data)
        if generation == 'FSS3':
            try:
                container = fss3.container_from_text(data)
                add('file', name, container, fss3.inspect(container).mode)
            except fss3.FSS3Error as e:
                problem = f'{name}: {e}'
        elif generation in ('FSS1', 'FSS2'):
            add('file', name, data, None)              # opened by the legacy engine
    if items:
        return items
    if problem:
        raise CryptoError(f'The encrypted content of this email cannot be read. {problem}')
    raise CryptoError('No encrypted text or encrypted attachment was found in this email. To '
                      'encrypt a whole email with its attachments, add the email file in Encrypt.')


def load_encrypted_text_file(path: str) -> str:
    """Load an encrypted text from a .txt/.b64/.asc file (e-mails: find_encrypted_in_email).
    Returns the text to put in the input box."""
    lower = path.lower()
    if not lower.endswith(TEXT_FILE_EXTS):
        raise CryptoError('Choose a .txt, .b64 or .asc file with the encrypted text.')
    limit = 4 * ((MAX_TEXT_SIZE + 8192 + 2) // 3) * 11 // 10
    try:
        raw = read_limited(path, limit)
    except (OSError, ValueError) as e:
        raise CryptoError(f'Could not read the file: {e}')
    text = raw.decode('utf-8', errors='replace')
    try:
        if fss3.detect_generation(text) == 'FSS3':
            container = fss3.container_from_text(text)
            info = fss3.inspect(container)
            if info.content_type == fss3.CONTENT_FILE:
                raise CryptoError('This text contains an encrypted file. Open the file itself in '
                                  'Decrypt.')
            return fss3.container_to_armor(container)
        eco = eco_parse(text, allow_fss2=True)   # SonarLink packets or a QRVaultLink QR text saved as a file
        if eco is not None and 'container' in eco:
            if eco['container'][:4] == b'FSS2':
                return base64.b64encode(eco['container']).decode('ascii')
            return fss3.container_to_armor(eco['container'])
        if not LEGACY_LOADED:
            raise _legacy_unavailable(text.strip().encode('ascii', errors='ignore'), 'encrypted text')
        encrypted = core.decode_container(text.strip().encode('ascii'))
    except CryptoError:
        raise
    except EcoTextError as e:
        raise CryptoError(str(e))
    except (UnicodeEncodeError, ValueError) as e:
        raise CryptoError(f'No valid encrypted text was found in this file: {e}')
    if encrypted.startswith(b'FSS2') and encrypted[6] == 1:
        raise CryptoError('This text contains an old encrypted file. Open the file itself in '
                          'Decrypt.')
    return text.strip()


def generate_keypair(keyname: str, password: Optional[str] = None,
                     password_kind: int = fss3.PASSWORD_FREE) -> dict:
    keyname = sanitize_filename(keyname)
    if not keyname:
        raise CryptoError('Invalid key name.')
    if not password:
        raise CryptoError('A private key must have a password.')
    try:
        public, private_container = fss3.generate_keypair(password, password_kind)
    except fss3.PasswordPolicyError as e:
        raise CryptoError(str(e))

    ensure_private_directory(KEYS_DIR)
    fingerprint = public.fingerprint()
    public_text = public.to_text()
    created = datetime.datetime.now()
    base_name = get_key_base_name(keyname, fingerprint, secrets.token_hex(8))
    private_file = os.path.join(KEYS_DIR, f'{base_name}_private{KEY_PRIVATE_EXT}')
    public_file = os.path.join(KEYS_DIR, f'{base_name}_public{KEY_PUBLIC_EXT}')
    info_file = os.path.join(KEYS_DIR, get_key_info_filename(base_name))
    qr_file = os.path.join(KEYS_DIR, f'{base_name}_public_qr.png')
    qr_data = public_key_qr_png(public_text)

    _write_atomic(private_file, private_container)
    _write_atomic(public_file, public_text.encode('ascii'))
    _write_atomic(qr_file, qr_data)
    info_text = (
        f"Key name:            {keyname}\n"
        f"Created:             {created.strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"Key type:            FSS3 (X25519 + ML-KEM-1024 hybrid)\n"
        f"Password protected:  yes (always)\n"
        f"Private key file:    {os.path.basename(private_file)}\n"
        f"Public key file:     {os.path.basename(public_file)}\n"
        f"Public key QR file:  {os.path.basename(qr_file)}\n"
        f"Fingerprint SHA-256 (FSS3 public key, full):\n"
        f"  {display_fingerprint(fingerprint)}\n"
    )
    try:
        _write_atomic(info_file, info_text.encode('utf-8'))
    except Exception:
        info_file = None  # Non-fatal: the keys themselves are what matters.

    log_operation('KEYGEN', private_file, 'FSS3-KEYS', 'SUCCESS', keyname=keyname,
                  key_fingerprint=fingerprint, additional='protected=True (gui)')
    return {
        'keyname': keyname, 'private_file': private_file, 'public_file': public_file,
        'info_file': info_file, 'qr_file': qr_file, 'qr_data': qr_data,
        'fingerprint': fingerprint, 'protected': True,
    }


class Worker(QObject):
    succeeded = Signal(dict)
    failed = Signal(str)

    def __init__(self, fn, kwargs):
        super().__init__()
        self._fn = fn
        self._kwargs = kwargs

    def run(self):
        try:
            result = self._fn(**self._kwargs)
        except CryptoError as e:
            self.failed.emit(str(e))
        except (ValueError, OSError) as e:
            self.failed.emit(str(e))
        except Exception as e:
            self.failed.emit(f'Unexpected error: {e}')
        else:
            self.succeeded.emit(result)


class PasswordField(QWidget):
    """A QLineEdit with a native show/hide toggle — copy/paste (Ctrl+C/V,
    right-click menu) work automatically, it's a built-in Qt control."""

    def __init__(self, placeholder: str = '', parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.edit = QLineEdit()
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.setPlaceholderText(placeholder)
        self.toggle = QToolButton()
        self.toggle.setText('Show')
        self.toggle.setCheckable(True)
        self.toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle.toggled.connect(self._on_toggle)
        self.clear_button = QToolButton()
        self.clear_button.setText('Clear')
        self.clear_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_button.clicked.connect(self._on_clear_clicked)
        layout.addWidget(self.edit, 1)
        layout.addWidget(self.toggle)
        layout.addWidget(self.clear_button)

    def _on_clear_clicked(self):
        self.clear()
        self.edit.setFocus()

    def _on_toggle(self, checked: bool):
        self.edit.setEchoMode(QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password)
        self.toggle.setText('Hide' if checked else 'Show')

    def text(self) -> str:
        return self.edit.text()

    def clear(self):
        self.edit.clear()
        self.toggle.setChecked(False)


class PasswordChooser(QWidget):
    """Password for encryption and for new private keys. Three options: the
    user's own password (preselected), random characters, or a passphrase,
    both generated by the engine and regenerable. The strength is shown but
    never blocks: the only hard rule is 12-128 characters."""

    changed = Signal()

    OWN, CHARACTERS, PASSPHRASE = 'own', 'characters', 'passphrase'

    def __init__(self, placeholder: str = 'Password', confirm: bool = False, parent=None):
        super().__init__(parent)
        self._generated = ''
        self._clipboard_value: Optional[str] = None
        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setSingleShot(True)
        self._clipboard_timer.timeout.connect(self._clear_clipboard)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        options = QHBoxLayout()
        options.setSpacing(6)
        self.option_group = QButtonGroup(self)
        self.option_group.setExclusive(True)
        self.option_buttons = {}
        for key, label in ((self.OWN, 'My password'), (self.CHARACTERS, 'Random characters'),
                           (self.PASSPHRASE, 'Passphrase')):
            button = QPushButton(label)
            button.setObjectName('checkToggle')
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self.option_group.addButton(button)
            self.option_buttons[key] = button
            options.addWidget(button)
        options.addStretch(1)
        layout.addLayout(options)
        self.option_note = QLabel('')
        self.option_note.setObjectName('fieldNote')
        self.option_note.setWordWrap(True)
        layout.addWidget(self.option_note)

        self.field = PasswordField(placeholder)
        layout.addWidget(self.field)
        self.edit = self.field.edit
        self.strength_bar = QProgressBar()
        self.strength_bar.setObjectName('strengthBar')
        self.strength_bar.setRange(0, 100)
        self.strength_bar.setTextVisible(False)
        self.strength_bar.setFixedHeight(6)
        self.strength_bar.setVisible(False)
        layout.addWidget(self.strength_bar)

        generated_row = QHBoxLayout()
        generated_row.setContentsMargins(0, 0, 0, 0)
        self.setObjectName('transparentRow')
        generated_row.addStretch(1)
        self.regenerate_button = QPushButton('Generate another')
        self.regenerate_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.regenerate_button.clicked.connect(self._generate)
        self.copy_button = QPushButton('Copy')
        self.copy_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_button.clicked.connect(self._copy)
        for button in (self.regenerate_button, self.copy_button):
            button.setMinimumHeight(34)
            generated_row.addWidget(button)
        self.generated_row = QWidget()
        self.generated_row.setObjectName('transparentRow')
        self.generated_row.setLayout(generated_row)
        layout.addWidget(self.generated_row)

        self.confirm_field = PasswordField('Repeat the password') if confirm else None
        if self.confirm_field is not None:
            layout.addWidget(self.confirm_field)
            self.confirm_field.edit.textChanged.connect(self._on_text)

        self.hint = QLabel('')
        self.hint.setObjectName('fieldNote')
        self.hint.setWordWrap(True)
        layout.addWidget(self.hint)

        self.option_buttons[self.OWN].setChecked(True)
        self.option_group.buttonToggled.connect(self._on_option)
        self.edit.textChanged.connect(self._on_text)
        self._sync_option_ui()
        self.refresh()

    # --- options ------------------------------------------------------------
    def option(self) -> str:
        for key, button in self.option_buttons.items():
            if button.isChecked():
                return key
        return self.OWN

    def _on_option(self, _button, checked: bool):
        if not checked:
            return
        if self.option() == self.OWN:
            self._generated = ''
            self.field.clear()
            if self.confirm_field is not None:
                self.confirm_field.clear()
        else:
            self._generate()
        self._sync_option_ui()
        self._on_text()

    def _sync_option_ui(self):
        option = self.option()
        self.generated_row.setVisible(option != self.OWN)
        notes = {
            self.OWN: 'Enter your own password, from 12 to 128 characters. The strength shown '
                      'below is only an estimate.',
            self.CHARACTERS: f'The program generated 12 random characters (about {fss3.GENERATED_CHARACTERS_BITS:g} bits). Keep '
                             'a copy in a safe place because the password cannot be recovered.',
            self.PASSPHRASE: f'The program generated 6 random words (about {fss3.GENERATED_PASSPHRASE_BITS:g} bits). A '
                             'passphrase is easier to remember and to read aloud. Keep a copy in '
                             'a safe place because it cannot be recovered.',
        }
        self.option_note.setText(notes[option])

    def _generate(self):
        if self.option() == self.CHARACTERS:
            value = fss3.generate_characters()
        else:
            value = fss3.generate_passphrase()
        self._generated = value
        self.edit.setText(value)
        self.field.toggle.setChecked(True)
        if self.confirm_field is not None:
            self.confirm_field.clear()
        self.copy_button.setText('Copy')

    def _copy(self):
        value = self.text()
        if not value:
            return
        QGuiApplication.clipboard().setText(value)
        self._clipboard_value = value
        self._clipboard_timer.start(CLIPBOARD_CLEAR_TIMEOUT * 1000)
        _flash_button_text(self.copy_button, f'Copied (clears in {CLIPBOARD_CLEAR_TIMEOUT}s)')

    def _clear_clipboard(self):
        if self._clipboard_value is not None and \
                QGuiApplication.clipboard().text() == self._clipboard_value:
            QGuiApplication.clipboard().clear()
        self._clipboard_value = None

    # --- values ---------------------------------------------------------------
    def text(self) -> str:
        return self.field.text()

    def is_generated(self) -> bool:
        return bool(self._generated) and self.text() == self._generated

    def kind(self) -> int:
        """PASSWORD_PASSPHRASE only for an unmodified generated passphrase."""
        if self.option() == self.PASSPHRASE and self.is_generated():
            return fss3.PASSWORD_PASSPHRASE
        return fss3.PASSWORD_FREE

    def _evaluation(self):
        return fss3.evaluate_password(self.text())

    def is_weak(self) -> bool:
        return bool(self.text()) and not self.is_generated() and self._evaluation().level == 'weak'

    def confirm_weak(self, parent: QWidget) -> bool:
        """Ask before using a weak password. Returns True to go on."""
        if not self.is_weak():
            return True
        evaluation = self._evaluation()
        details = '\n'.join('• ' + note for note in evaluation.notes)
        answer = QMessageBox.question(
            parent, 'Weak password',
            f'This password is weak (estimate of about {evaluation.bits:.0f} bits). Anyone who obtains the '
            'encrypted data could try to guess it.\n'
            + (f'\n{details}\n' if details else '')
            + ('\n'
               'A generated password or passphrase is stronger. Do you want to use this password '
               'anyway?'),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        return answer == QMessageBox.StandardButton.Yes

    def _on_text(self, *_):
        if self._generated and self.text() != self._generated:
            # An edited generated password becomes the user's own password.
            self._generated = ''
            self.option_group.blockSignals(True)
            self.option_buttons[self.OWN].setChecked(True)
            self.option_group.blockSignals(False)
            self._sync_option_ui()
        self.refresh()
        self.changed.emit()

    def refresh(self) -> bool:
        """Update the hint; True when the password can be used (12-128
        characters and, if asked, confirmed). Strength never blocks."""
        password = self.text()
        length = len(unicodedata.normalize('NFC', password))
        valid = False
        self._update_strength_bar(password, length)
        if not password:
            message, state = ('Use 12 to 128 characters. Enter your own password or let the '
                              'program generate one.'), ''
        elif length < fss3.PASSWORD_MIN_LENGTH:
            message, state = (f'Use at least {fss3.PASSWORD_MIN_LENGTH} characters. You have entered {length}.'), 'error'
        elif length > fss3.PASSWORD_MAX_LENGTH:
            message, state = f'Use at most {fss3.PASSWORD_MAX_LENGTH} characters.', 'error'
        else:
            valid = True
            if self.is_generated():
                bits = (fss3.GENERATED_PASSPHRASE_BITS if self.option() == self.PASSPHRASE
                        else fss3.GENERATED_CHARACTERS_BITS)
                message, state = f'Strong password (generated, about {bits:g} bits).', 'ok'
            else:
                evaluation = self._evaluation()
                notes = (' ' + ' '.join(evaluation.notes)) if evaluation.notes else ''
                if evaluation.level == 'strong':
                    message, state = (f'Strong password (estimate of about {evaluation.bits:.0f} bits).'
                                      + notes), 'ok'
                elif evaluation.level == 'medium':
                    message, state = (f'Medium password (estimate of about {evaluation.bits:.0f} bits). A longer or '
                                      'generated password is stronger.' + notes), 'weak'
                else:
                    message, state = (f'Weak password (estimate of about {evaluation.bits:.0f} bits). You will be '
                                      'asked to confirm before using it.' + notes), 'error'
            if self.confirm_field is not None:
                confirmation = self.confirm_field.text()
                if not confirmation:
                    message += ' Repeat it below to confirm.'
                    valid = False
                elif confirmation != password:
                    message, state, valid = 'The two passwords do not match.', 'error', False
                else:
                    message += ' Confirmed.'
        self.hint.setProperty('state', state)
        self.hint.setText(message)
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)
        return valid

    def set_entry_only(self):
        """Only a field to type an existing password (used for decryption)."""
        self._entry_only = True
        for button in self.option_buttons.values():
            button.setVisible(False)
        for widget in (self.option_note, self.generated_row, self.strength_bar, self.hint):
            widget.setVisible(False)

    def _update_strength_bar(self, password: str, length: int):
        if getattr(self, '_entry_only', False):
            self.strength_bar.setVisible(False)
            return
        if not password:
            self.strength_bar.setVisible(False)
            return
        if self.is_generated():
            bits, level = fss3.GENERATED_PASSPHRASE_BITS, 'strong'
        else:
            evaluation = self._evaluation()
            bits, level = evaluation.bits, evaluation.level
        if length < fss3.PASSWORD_MIN_LENGTH:
            level = 'weak'
        self.strength_bar.setValue(int(min(bits, 90) / 90 * 100))
        self.strength_bar.setProperty('level', level)
        self.strength_bar.style().unpolish(self.strength_bar)
        self.strength_bar.style().polish(self.strength_bar)
        self.strength_bar.setVisible(True)

    def clear(self):
        self._generated = ''
        self.option_group.blockSignals(True)
        self.option_buttons[self.OWN].setChecked(True)
        self.option_group.blockSignals(False)
        self.field.clear()
        if self.confirm_field is not None:
            self.confirm_field.clear()
        self._sync_option_ui()
        self.refresh()


class DropZone(QFrame):
    """Accept a local file dropped from the operating-system file manager."""

    filesChosen = Signal(list)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.start_dir = lambda: APP_DIR      # folder where 'Browse files' starts
        self.setObjectName('dropZone')
        self.setAcceptDrops(True)
        self.setMinimumHeight(110)

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(10)

        self.icon_label = QLabel('+')
        self.icon_label.setObjectName('dropIcon')
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.hint_label = QLabel('Drop files here (up to 5)')
        self.hint_label.setObjectName('dropHint')
        self.hint_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.sub_label = QLabel('or')
        self.sub_label.setObjectName('dropSub')
        self.sub_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.browse_button = QPushButton('Browse files…')
        self.browse_button.setObjectName('browseButton')
        self.browse_button.setMinimumSize(160, 42)
        self.browse_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.browse_button.clicked.connect(self._browse)

        layout.addWidget(self.icon_label)
        layout.addWidget(self.hint_label)
        layout.addWidget(self.sub_label)
        layout.addWidget(self.browse_button, 0, Qt.AlignmentFlag.AlignCenter)

    def _browse(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, 'Choose files', self.start_dir(), 'All files (*)')
        if paths:
            self.filesChosen.emit(paths)

    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setProperty('dragActive', True)
            self.style().unpolish(self)
            self.style().polish(self)

    def dragLeaveEvent(self, event):
        self.setProperty('dragActive', False)
        self.style().unpolish(self)
        self.style().polish(self)

    def dropEvent(self, event: QDropEvent):
        self.setProperty('dragActive', False)
        self.style().unpolish(self)
        self.style().polish(self)
        urls = event.mimeData().urls()
        if not urls:
            return
        paths = [u.toLocalFile() for u in urls
                 if u.toLocalFile() and os.path.isfile(u.toLocalFile())]
        if paths:
            self.filesChosen.emit(paths)


class FileChip(QFrame):
    """The currently selected file — name, size, and a way to clear it."""

    cleared = Signal()

    def __init__(self, parent=None, badge: str = 'FILE'):
        super().__init__(parent)
        self.setObjectName('fileChip')
        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 10, 10, 10)
        outer.setSpacing(4)
        layout = QHBoxLayout()
        outer.addLayout(layout)

        icon = QLabel(badge)
        icon.setObjectName('fileTypeBadge')
        self.name_label = QLabel('')
        self.name_label.setObjectName('fileChipName')
        self.name_label.setTextFormat(Qt.TextFormat.PlainText)
        # A long file name must never force the whole panel wider: it takes the
        # free space in the row and wraps (at _ . - or every few characters)
        # when there isn't enough, so the whole name stays readable.
        self.name_label.setWordWrap(True)
        self.name_label.setMinimumWidth(1)
        self.name_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.size_label = QLabel('')
        self.size_label.setObjectName('fileChipSize')

        remove = QToolButton()
        remove.setText('✕')
        remove.setObjectName('fileChipRemove')
        remove.setCursor(Qt.CursorShape.PointingHandCursor)
        remove.clicked.connect(self.cleared.emit)

        layout.addWidget(icon)
        layout.addWidget(self.name_label, 1)
        layout.addWidget(self.size_label)
        layout.addWidget(remove)

        # Per-file outcome shown under the row (only used for files that failed).
        self.result_label = QLabel('')
        self.result_label.setObjectName('fieldNote')
        self.result_label.setTextFormat(Qt.TextFormat.PlainText)
        self.result_label.setProperty('state', 'error')
        self.result_label.setWordWrap(True)
        self.result_label.setVisible(False)
        outer.addWidget(self.result_label)
        self.hide()

    def set_result(self, message: str):
        self.result_label.setText(message)
        self.result_label.setVisible(bool(message))

    def clear_result(self):
        self.set_result('')

    def set_file(self, path: str, size: Optional[int] = None):
        name = os.path.basename(path)
        parts = re.split(r'(?<=[_.\-])', name)
        self.name_label.setText('\u200b'.join(
            _soft_wrap(part, 24) if len(part) > 24 else part for part in parts))
        try:
            self.size_label.setText(format_size(os.path.getsize(path) if size is None else size))
        except OSError:
            self.size_label.setText('')
        self.show()


def _local_files(event) -> list:
    """Local files carried by a drag-and-drop event (folders are ignored)."""
    mime = event.mimeData()
    if not mime.hasUrls():
        return []
    return [u.toLocalFile() for u in mime.urls()
            if u.toLocalFile() and os.path.isfile(u.toLocalFile())]


class _FileDropFilter(QObject):
    """Lets any widget accept files dropped from the file manager. Other drags
    (for example text being dragged) are left to the widget."""

    def __init__(self, callback, highlight: Optional[QWidget], parent: QObject):
        super().__init__(parent)
        self._callback = callback
        self._highlight = highlight

    def _set_highlight(self, on: bool):
        if self._highlight is not None:
            self._highlight.setProperty('dragActive', on)
            self._highlight.style().unpolish(self._highlight)
            self._highlight.style().polish(self._highlight)

    def eventFilter(self, obj, event):
        kind = event.type()
        if kind in (QEvent.Type.DragEnter, QEvent.Type.DragMove):
            if _local_files(event):
                event.acceptProposedAction()
                self._set_highlight(True)
                return True
        elif kind == QEvent.Type.DragLeave:
            self._set_highlight(False)
        elif kind == QEvent.Type.Drop:
            paths = _local_files(event)
            self._set_highlight(False)
            if paths:
                event.acceptProposedAction()
                self._callback(paths)
                return True
        return False


def accept_file_drops(widget: QWidget, callback, highlight: Optional[QWidget] = None):
    """Make `widget` accept dropped files; `callback(paths)` receives them."""
    widget.setAcceptDrops(True)
    widget.installEventFilter(_FileDropFilter(callback, highlight, widget))


class ContactCombo(QComboBox):
    """List of contacts. The mouse wheel is ignored, so scrolling the page over
    the list can never change the recipient by accident."""

    def wheelEvent(self, event):
        event.ignore()


class KeyPicker(QWidget):
    """Browse for a key file. A public key (FSS3 .fss3pub) is validated and
    fingerprinted immediately. A private key is only checked for its type
    here (FSS3 .fss3key, or an old RSA .pem that only opens FSS2 files): it
    is unlocked with its password when it is actually used."""

    changed = Signal()  # emitted once the key is settled (loaded, failed, or cleared)

    def __init__(self, browse_label: str, dialog_title: str, mode: str = 'public', parent=None,
                 contacts: bool = False, start_dir: str = ''):
        super().__init__(parent)
        self.mode = mode
        self._start_dir = start_dir or (CONTACTS_DIR if contacts else KEYS_DIR)
        self.contact_combo: Optional[ContactCombo] = None
        self._load_label = browse_label
        self._change_label = 'Change key…' if mode == 'any' else f'Change {mode} key…'
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        if contacts:
            self.contact_combo = ContactCombo()
            self.contact_combo.setCursor(Qt.CursorShape.PointingHandCursor)
            self.contact_combo.activated.connect(self._on_contact_chosen)
            layout.addWidget(self.contact_combo)

        row = QHBoxLayout()
        row.setSpacing(6)
        self.path_edit = QLineEdit()
        self.path_edit.setReadOnly(True)
        self.path_edit.setPlaceholderText('No key selected. Drop a key file here or load one.')
        self.browse_button = QPushButton(browse_label)
        self.browse_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_button = QPushButton('Clear')
        self.clear_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_button.setEnabled(False)
        row.addWidget(self.path_edit, 1)
        row.addWidget(self.browse_button)
        row.addWidget(self.clear_button)
        layout.addLayout(row)

        self.fingerprint_label = QLabel('')
        self.fingerprint_label.setObjectName('fingerprint')
        self.fingerprint_label.setWordWrap(True)
        layout.addWidget(self.fingerprint_label)

        self._dialog_title = dialog_title
        self.browse_button.clicked.connect(self._browse)
        self.clear_button.clicked.connect(self.clear)
        # A key file can be dragged onto the row (or the field) instead of browsing.
        for target in (self, self.path_edit):
            accept_file_drops(target, self._on_dropped, highlight=self.path_edit)
        self.public_key = None            # fss3.PublicKey (public mode)
        self.key_file: Optional[dict] = None  # read_private_key_file() result (private mode)
        self.own_key_note: Optional[QLabel] = None
        if contacts:
            self.own_key_note = QLabel('This is your own key. Only you will be able to open what you '
                                       'encrypt with it.')
            self.own_key_note.setObjectName('fieldNote')
            self.own_key_note.setProperty('state', 'weak')
            self.own_key_note.setWordWrap(True)
            self.own_key_note.setVisible(False)
            layout.addWidget(self.own_key_note)
            self.refresh_contacts()

    def refresh_contacts(self):
        """Reload the list. A selected contact that no longer exists is unloaded."""
        if self.contact_combo is None:
            return
        current = self.contact_combo.currentData()
        fingerprint = self.public_key.fingerprint() if self.public_key else ''
        usable = [c for c in list_contacts() if not c['problem']]
        self.contact_combo.clear()
        self.contact_combo.addItem('Choose a contact…' if usable else 'No contacts saved yet', None)
        for contact in usable:
            self.contact_combo.addItem(f'{contact["name"]}  ({key_reference(contact["fingerprint"])})',
                                       contact['path'])
        self.contact_combo.setEnabled(bool(usable))
        if not current:
            return
        match = next((c for c in usable if c['fingerprint'] == fingerprint), None)
        if match is None:
            self.clear()
            return
        self.contact_combo.setCurrentIndex(self.contact_combo.findData(match['path']))
        self.path_edit.setText(match['path'])          # it may have been renamed

    def _on_contact_chosen(self, index: int):
        path = self.contact_combo.itemData(index)
        if path:
            self.load(path)
            self.contact_combo.setCurrentIndex(index if self.public_key is not None else 0)
        elif self.has_key():
            self.clear()

    def has_key(self) -> bool:
        if self.mode == 'any':
            return self.public_key is not None or self.key_file is not None
        return (self.public_key is not None) if self.mode == 'public' else (self.key_file is not None)

    def _browse(self):
        if self.mode == 'public':
            file_filter = 'FSS3 public keys (*.fss3pub *.txt);;All files (*)'
        elif self.mode == 'any':
            file_filter = 'Keys (*.fss3key *.fss3pub *.pem);;All files (*)'
        else:
            file_filter = 'Private keys (*.fss3key *.pem);;All files (*)'
        if self.contact_combo is not None:
            try:
                ensure_private_directory(CONTACTS_DIR)     # it does not exist before the first contact
            except Exception as e:
                self.show_error(str(e))
                return
        path, _ = QFileDialog.getOpenFileName(self, self._dialog_title, self._start_dir, file_filter)
        if path:
            self.load(path)

    def _on_dropped(self, paths: list):
        if len(paths) != 1:
            self.show_error('Drop one key file at a time.')
            return
        self.load(paths[0])

    def load(self, path: str):
        self.path_edit.setText(path)
        if self.contact_combo is not None:
            self.contact_combo.setCurrentIndex(0)      # set again when chosen from the list
            self.own_key_note.setVisible(False)
        self.clear_button.setEnabled(True)
        self.browse_button.setText(self._load_label)
        self.public_key = None
        self.key_file = None
        self.fingerprint_label.setText('')
        try:
            if self.mode == 'public':
                if self.contact_combo is not None:
                    check_contact_file(path)
                self.public_key = read_public_key_file(path)
                self.show_fingerprint(self.public_key.fingerprint())
                if self.contact_combo is not None:         # a known key: show whose it is
                    known = contact_with_key(self.public_key.fingerprint())
                    self.contact_combo.setCurrentIndex(
                        max(self.contact_combo.findData(known['path']), 0) if known else 0)
                if self.own_key_note is not None:
                    self.own_key_note.setVisible(is_own_public_key(self.public_key.fingerprint()))
            elif self.mode == 'any':
                try:
                    self.public_key = read_public_key_file(path)
                    self.show_fingerprint(self.public_key.fingerprint())
                except CryptoError:
                    self.key_file = read_private_key_file(path)
                    self.fingerprint_label.setProperty('state', 'ok')
                    self.fingerprint_label.setText('Private key selected.')
                    self._restyle()
            else:
                self.key_file = read_private_key_file(path)
                if self.key_file['kind'] == 'fss3':
                    self.fingerprint_label.setProperty('state', 'ok')
                    self.fingerprint_label.setText('Private key loaded. Enter its password.')
                else:
                    self.fingerprint_label.setProperty('state', 'ok')
                    self.fingerprint_label.setText(
                        'Old RSA private key loaded. It opens only old FSS2 files. Enter its '
                        'password if it has one.')
                self._restyle()
        except CryptoError as e:
            self.show_error(str(e))
            self.changed.emit()
            return
        self.browse_button.setText(self._change_label)
        self.changed.emit()

    def clear(self):
        self.path_edit.clear()
        if self.contact_combo is not None:
            self.contact_combo.setCurrentIndex(0)
            self.own_key_note.setVisible(False)
        self.clear_button.setEnabled(False)
        self.browse_button.setText(self._load_label)
        self.public_key = None
        self.key_file = None
        self.fingerprint_label.setText('')
        self.changed.emit()

    def show_fingerprint(self, fingerprint: Optional[str]):
        if not fingerprint:
            return
        self.fingerprint_label.setProperty('state', 'ok')
        self.fingerprint_label.setText(f'SHA-256 fingerprint: {display_fingerprint(fingerprint)}')
        self._restyle()

    def show_error(self, message: str):
        self.fingerprint_label.setProperty('state', 'error')
        self.fingerprint_label.setText(message)
        self._restyle()

    def _restyle(self):
        self.fingerprint_label.style().unpolish(self.fingerprint_label)
        self.fingerprint_label.style().polish(self.fingerprint_label)


class StatusStrip(QFrame):
    """The result panel: success (path + copy/save-as + fingerprint) or a
    plain error message. Hidden until the first operation finishes."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('statusStrip')
        self.setVisible(False)

        self.layout_ = QVBoxLayout(self)
        self.layout_.setContentsMargins(16, 14, 16, 14)
        self.layout_.setSpacing(8)

        title_row = QHBoxLayout()
        self.title_label = QLabel('')
        self.title_label.setObjectName('statusTitle')
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.clear_button = QPushButton('Clear result')
        self.clear_button.setVisible(False)
        title_row.addWidget(self.title_label)
        title_row.addStretch(1)
        title_row.addWidget(self.clear_button)
        self.layout_.addLayout(title_row)

        self.detail_label = QLabel('')
        self.detail_label.setObjectName('statusDetail')
        self.detail_label.setTextFormat(Qt.TextFormat.PlainText)  # may show pasted or decrypted text
        self.detail_label.setWordWrap(True)
        self.layout_.addWidget(self.detail_label)

        path_row = QHBoxLayout()
        path_row.setSpacing(6)
        self.path_edit = QLineEdit()
        self.path_edit.setReadOnly(True)
        self.copy_button = QPushButton('Copy path')
        self.copy_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.save_as_button = QPushButton('Save a copy as…')
        self.save_as_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_folder_button = QPushButton('Open folder')
        self.open_folder_button.setCursor(Qt.CursorShape.PointingHandCursor)
        path_row.addWidget(self.path_edit, 1)
        path_row.addWidget(self.copy_button)
        path_row.addWidget(self.save_as_button)
        path_row.addWidget(self.open_folder_button)
        self.path_row_widget = QWidget()
        self.path_row_widget.setLayout(path_row)
        self.layout_.addWidget(self.path_row_widget)

        self.copy_button.clicked.connect(self._copy_path)
        self.open_folder_button.clicked.connect(self._open_folder)

    def _copy_path(self):
        QGuiApplication.clipboard().setText(self.path_edit.text())
        _flash_button_text(self.copy_button, 'Copied')

    def _open_folder(self):
        path = self.path_edit.text()
        if path:
            open_folder(os.path.dirname(path))

    def show_success(self, title: str, path: str, extra: str = ''):
        self.setProperty('state', 'success')
        self.title_label.setText(title)
        self.detail_label.setText(extra)
        self.detail_label.setVisible(bool(extra))
        self.path_edit.setText(path)
        self.path_row_widget.setVisible(True)
        self.copy_button.setText('Copy path')
        self.setVisible(True)
        self._restyle()

    def show_note(self, title: str, text: str):
        """A result with no file: a title and a text."""
        self.setProperty('state', 'success')
        self.title_label.setText(title)
        self.detail_label.setText(text)
        self.detail_label.setVisible(bool(text))
        self.path_row_widget.setVisible(False)
        self.setVisible(True)
        self._restyle()

    def show_error(self, message: str):
        self.setProperty('state', 'error')
        self.title_label.setText('Operation failed')
        self.detail_label.setText(message)
        self.detail_label.setVisible(True)
        self.path_row_widget.setVisible(False)
        self.setVisible(True)
        self._restyle()

    def clear(self):
        self.title_label.clear()
        self.detail_label.clear()
        self.path_edit.clear()
        self.copy_button.setText('Copy path')
        self.setProperty('state', '')
        self.setVisible(False)
        self._restyle()

    def _restyle(self):
        self.style().unpolish(self)
        self.style().polish(self)


def segmented_for_combo(combo: QComboBox) -> QWidget:
    """Two-button switch (like Encrypt | Decrypt) that drives a hidden combo box,
    so the rest of the panel keeps working with the combo as before."""
    wrap = QWidget()
    wrap.setObjectName('modeToggle')
    row = QHBoxLayout(wrap)
    row.setSpacing(0)
    group = QButtonGroup(wrap)
    group.setExclusive(True)
    for index in range(combo.count()):
        button = QPushButton(combo.itemText(index))
        button.setCheckable(True)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setObjectName('modeLeft' if index == 0 else 'modeRight')
        group.addButton(button, index)
        row.addWidget(button)
    group.idToggled.connect(lambda index, checked: checked and combo.setCurrentIndex(index))
    combo.currentIndexChanged.connect(lambda index: group.button(index).setChecked(True))
    group.button(max(combo.currentIndex(), 0)).setChecked(True)
    combo.setVisible(False)
    wrap._group = group
    return wrap


def collapsible_note(text: str, title: str = 'How it works') -> QWidget:
    """A short 'How it works' link that opens a longer explanation."""
    wrap = QWidget()
    wrap.setObjectName('transparentRow')
    layout = QVBoxLayout(wrap)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(4)
    toggle = QToolButton()
    toggle.setObjectName('linkButton')
    toggle.setCheckable(True)
    toggle.setCursor(Qt.CursorShape.PointingHandCursor)
    toggle.setText(f'ⓘ {title} ▸')
    label = QLabel(text)
    label.setObjectName('fieldNote')
    label.setWordWrap(True)
    label.setVisible(False)
    toggle.toggled.connect(lambda on: (label.setVisible(on),
                                       toggle.setText(f"ⓘ {title} {'▾' if on else '▸'}")))
    layout.addWidget(toggle, 0, Qt.AlignmentFlag.AlignLeft)
    layout.addWidget(label)
    return wrap


DECRYPTED_REMINDER = (('Decrypted files can be read by anyone who opens the folder. Delete them '
                       'when you no longer need them.'))


class FilePanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._paths_by_mode = {'encrypt': [], 'decrypt': []}
        self.selected_paths = self._paths_by_mode['encrypt']
        self._file_chips: dict = {}
        self._run_queue: list = []
        self._batch_results: list = []
        self._thread: Optional[QThread] = None
        self._worker: Optional[Worker] = None
        self._last_data: Optional[bytes] = None
        self._last_saved_path = ''
        self._base64_source_path = ''
        self._base64_target_path = ''
        self._file_started_at = 0.0

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 18)
        root.setSpacing(10)

        heading = QLabel('Multi Files')
        heading.setObjectName('panelHeading')
        subheading = QLabel(
            '<b>Encrypt or decrypt up to 5 files at once, with a password or with keys. Each '
            'file is saved separately.</b>')
        subheading.setObjectName('panelSubheading')
        subheading.setWordWrap(True)
        heading_row = QHBoxLayout()
        heading_row.addWidget(heading)
        heading_row.addStretch(1)
        root.addLayout(heading_row)
        root.addWidget(subheading)

        self.credentials_warning = QLabel(
            '⚠ If you lose the password or the private key, the data cannot be recovered. There '
            'is no backdoor and no master key. Share a password only through a secure channel '
            'and never together with the encrypted content.')
        self.credentials_warning.setObjectName('fieldNote')
        self.credentials_warning.setProperty('state', 'weak')
        self.credentials_warning.setWordWrap(True)
        root.addWidget(self.credentials_warning)
        self.credentials_warning.style().unpolish(self.credentials_warning)
        self.credentials_warning.style().polish(self.credentials_warning)

        root.addWidget(collapsible_note(
            'Use this page to encrypt or decrypt several files in one operation. Each encrypted '
            'file is saved as a separate .fss3 file. To send a message together with files, use '
            'Encrypt.\n\n'
            'Steps\n'
            '1. Choose Encrypt or Decrypt.\n'
            '2. Add up to 5 files, with a total size of 1 GB.\n'
            '3. Choose Password or Keys, then press the button at the bottom.\n\n'
            'Where to find your files\n'
            '• Encrypted files are saved in the encrypted folder and decrypted files in the '
            'decrypted folder. Your original files are not changed.\n'
            '• Decrypted files can be read by anyone who opens the folder. They keep their '
            'original names. If a name already exists, a number is added, for example report '
            '(1).pdf.\n\n'
            'Other content\n'
            '• To open an encrypted message that contains text, use Decrypt.\n'
            '• Files in the old FSS2 format can also be opened here.'))

        mode_row = QHBoxLayout()
        mode_row.setSpacing(0)
        self.encrypt_toggle = QPushButton('Encrypt')
        self.decrypt_toggle = QPushButton('Decrypt')
        for b in (self.encrypt_toggle, self.decrypt_toggle):
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
        self.encrypt_toggle.setObjectName('modeLeft')
        self.decrypt_toggle.setObjectName('modeRight')
        self.encrypt_toggle.setChecked(True)
        self.mode_group = QButtonGroup(self)
        self.mode_group.setExclusive(True)
        self.mode_group.addButton(self.encrypt_toggle)
        self.mode_group.addButton(self.decrypt_toggle)
        self.mode_group.buttonToggled.connect(self._on_mode_changed)
        mode_row.addWidget(self.encrypt_toggle)
        mode_row.addWidget(self.decrypt_toggle)
        mode_wrap = QWidget()
        mode_wrap.setObjectName('modeToggle')
        mode_wrap.setLayout(mode_row)
        root.addWidget(mode_wrap, 0, Qt.AlignmentFlag.AlignLeft)

        self.dropzone = DropZone()
        # Files to encrypt can be anywhere: start from the main folder of the program.
        # Files to decrypt start from the folder of the encrypted files, as in Decrypt.
        self.dropzone.start_dir = lambda: (
            ENCRYPTED_DIR if self._current_mode() == 'decrypt' and os.path.isdir(ENCRYPTED_DIR)
            else APP_DIR)
        self.dropzone.filesChosen.connect(self._add_files)
        root.addWidget(self.dropzone)

        self.files_list_layout = QVBoxLayout()
        self.files_list_layout.setContentsMargins(0, 0, 0, 0)
        self.files_list_layout.setSpacing(6)
        self.files_list_widget = QWidget()
        self.files_list_widget.setLayout(self.files_list_layout)
        root.addWidget(self.files_list_widget)

        files_actions_row = QHBoxLayout()
        self.files_count_label = QLabel('')
        self.files_count_label.setObjectName('fieldNote')
        files_actions_row.addWidget(self.files_count_label)
        self.files_not_loaded_label = QLabel('')
        self.files_not_loaded_label.setObjectName('fieldNote')
        self.files_not_loaded_label.setProperty('state', 'error')
        self.files_not_loaded_label.setContentsMargins(10, 0, 0, 0)
        self.files_not_loaded_label.setWordWrap(True)
        files_actions_row.addWidget(self.files_not_loaded_label, 1)
        self.clear_all_files_button = QPushButton('Clear all files')
        self.clear_all_files_button.clicked.connect(self._clear_all_files)
        self.clear_all_files_button.setVisible(False)
        files_actions_row.addWidget(self.clear_all_files_button)
        files_actions_row.setContentsMargins(0, 0, 0, 0)
        self.files_actions_widget = QWidget()
        self.files_actions_widget.setObjectName('transparentRow')
        self.files_actions_widget.setLayout(files_actions_row)
        root.addWidget(self.files_actions_widget)

        method_label = QLabel('Method')
        method_label.setObjectName('fieldLabel')
        root.addWidget(method_label)
        self.method_combo = QComboBox()
        self.method_combo.addItem('Password', 'aes')
        self.method_combo.addItem('Keys', 'rsa')
        self.method_combo.currentIndexChanged.connect(self._on_method_changed)
        root.addWidget(self.method_combo)
        root.addWidget(segmented_for_combo(self.method_combo), 0, Qt.AlignmentFlag.AlignLeft)

        self.fields_stack = PageSwitch()
        root.addWidget(self.fields_stack)

        self.aes_encrypt_page = self._build_aes_encrypt_page()
        self.aes_decrypt_page = self._build_aes_decrypt_page()
        self.rsa_encrypt_page = self._build_rsa_encrypt_page()
        self.rsa_decrypt_page = self._build_rsa_decrypt_page()
        for page in (self.aes_encrypt_page, self.aes_decrypt_page,
                     self.rsa_encrypt_page, self.rsa_decrypt_page):
            self.fields_stack.addWidget(page)

        self.action_button = QPushButton('Encrypt file')
        self.action_button.setObjectName('primaryButton')
        self.action_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.action_button.setEnabled(False)
        self.action_button.clicked.connect(self._run)
        root.addWidget(self.action_button)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)  # indeterminate
        self.progress.setVisible(False)
        self.progress.setTextVisible(False)
        root.addWidget(self.progress)

        self.status = StatusStrip()
        # Results are saved automatically in the output folders; "Open folder" is enough.
        self.status.save_as_button.setVisible(False)
        self.status.clear_button.setVisible(True)
        self.status.clear_button.clicked.connect(self._clear_result)
        base64_row = QHBoxLayout()
        self.base64_note = QLabel(
            ('A Base64 copy is a text version of the encrypted file, for services that accept '
             'only text.'))
        self.base64_note.setObjectName('fieldNote')
        self.base64_note.setWordWrap(True)
        self.export_base64_button = QPushButton('Export Base64 copy')
        self.export_base64_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_base64_button.clicked.connect(self._export_base64)
        base64_row.addWidget(self.base64_note, 1)
        base64_row.addWidget(self.export_base64_button)
        self.base64_row_widget = QWidget()
        self.base64_row_widget.setLayout(base64_row)
        self.base64_row_widget.setVisible(False)
        self.status.layout_.addWidget(self.base64_row_widget)
        root.addWidget(self.status)

        end_session_row = QHBoxLayout()
        end_session_row.addStretch(1)
        self.end_session_button = QPushButton('Clear all')
        self.end_session_button.clicked.connect(self._end_session)
        end_session_row.addWidget(self.end_session_button)
        root.addLayout(end_session_row)
        end_session_note = QLabel(
            'Clears the loaded files, the results, the password and the keys on this page. Saved '
            'files and contacts are not deleted.')
        end_session_note.setObjectName('fieldNote')
        end_session_note.setWordWrap(True)
        end_session_note.setAlignment(Qt.AlignmentFlag.AlignRight)
        root.addWidget(end_session_note)

        root.addStretch(1)

        self._sync_fields_page()
        self._wire_validation()
        self._update_files_count()

    def _build_aes_encrypt_page(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        pw_label = QLabel('Password')
        pw_label.setObjectName('fieldLabel')
        layout.addWidget(pw_label)
        self.aes_enc_password = PasswordChooser('Encryption password', confirm=True)
        layout.addWidget(self.aes_enc_password)
        return w

    def _build_aes_decrypt_page(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        pw_label = QLabel('Password')
        pw_label.setObjectName('fieldLabel')
        layout.addWidget(pw_label)
        self.aes_dec_password = PasswordField('Password used for encryption')
        layout.addWidget(self.aes_dec_password)
        return w

    def _build_rsa_encrypt_page(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        note = QLabel('Each file is encrypted with a new random key. The recipient’s public key '
                      'protects that key with two combined algorithms, X25519 and the NIST '
                      'post-quantum standard ML-KEM-1024. Both would have to be broken to open '
                      'the file.')
        note.setObjectName('fieldNote')
        note.setWordWrap(True)
        layout.addWidget(note)
        label = QLabel('Recipient’s public key')
        label.setObjectName('fieldLabel')
        layout.addWidget(label)
        self.rsa_enc_key = KeyPicker('Load public key…', 'Choose the public key', mode='public',
                                     contacts=True)
        layout.addWidget(self.rsa_enc_key)
        self.reference_box, reference_note = key_reference_option()
        layout.addWidget(self.reference_box)
        layout.addWidget(reference_note)
        return w

    def _build_rsa_decrypt_page(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        label = QLabel('Your private key')
        label.setObjectName('fieldLabel')
        layout.addWidget(label)
        self.rsa_dec_key = KeyPicker('Load private key…', 'Choose the private key', mode='private')
        layout.addWidget(self.rsa_dec_key)
        pw_label = QLabel('Private key password')
        pw_label.setObjectName('fieldLabel')
        layout.addWidget(pw_label)
        self.rsa_dec_password = PasswordField('Private key password')
        layout.addWidget(self.rsa_dec_password)
        legacy_note = QLabel('Old FSS2 files encrypted with RSA need your old RSA key (.pem). '
                             'New files need your FSS3 key (.fss3key).')
        legacy_note.setObjectName('fieldNote')
        legacy_note.setWordWrap(True)
        layout.addWidget(legacy_note)
        return w

    def _wire_validation(self):
        self.aes_enc_password.changed.connect(self._validate)
        self.aes_dec_password.edit.textChanged.connect(self._validate)
        self.rsa_dec_password.edit.textChanged.connect(self._validate)
        self.rsa_enc_key.changed.connect(self._validate)
        self.rsa_dec_key.changed.connect(self._validate)
        # Removing the private key also wipes the password typed for it.
        self.rsa_dec_key.clear_button.clicked.connect(self.rsa_dec_password.clear)

    def _on_mode_changed(self, *_):
        self._switch_mode_files()
        self._sync_fields_page()
        self._validate()

    def _switch_mode_files(self):
        self.selected_paths = self._paths_by_mode[self._current_mode()]
        for chip in self._file_chips.values():
            self.files_list_layout.removeWidget(chip)
            chip.deleteLater()
        self._file_chips = {}
        for path in self.selected_paths:
            chip = FileChip()
            chip.set_file(path)
            chip.cleared.connect(lambda p=path: self._remove_file(p))
            self.files_list_layout.addWidget(chip)
            self._file_chips[path] = chip
        self._update_files_count()
        self.status.setVisible(False)

    def _on_method_changed(self, *_):
        self._sync_fields_page()
        self._validate()

    def _current_mode(self) -> str:
        return 'encrypt' if self.encrypt_toggle.isChecked() else 'decrypt'

    def _current_method(self) -> str:
        return self.method_combo.currentData()

    def _sync_fields_page(self):
        mode, method = self._current_mode(), self._current_method()
        if method == 'aes' and mode == 'encrypt':
            self.fields_stack.setCurrentWidget(self.aes_encrypt_page)
        elif method == 'aes' and mode == 'decrypt':
            self.fields_stack.setCurrentWidget(self.aes_decrypt_page)
        elif method == 'rsa' and mode == 'encrypt':
            self.fields_stack.setCurrentWidget(self.rsa_encrypt_page)
        else:
            self.fields_stack.setCurrentWidget(self.rsa_decrypt_page)
        self._update_action_button_text()
        self.status.setVisible(False)

    def _file_size(self, path: str) -> int:
        try:
            return os.path.getsize(path)
        except OSError:
            return 0

    def _add_files(self, paths: list):
        added = 0
        skipped_cap = 0
        skipped_size = 0
        total_bytes = sum(self._file_size(p) for p in self.selected_paths)
        for raw in paths:
            path = os.path.abspath(raw)
            if path in self.selected_paths:
                continue
            if len(self.selected_paths) >= 5:
                skipped_cap += 1
                continue
            file_size = self._file_size(path)
            if total_bytes + file_size > MAX_FILE_SIZE:
                skipped_size += 1
                continue
            self.selected_paths.append(path)
            chip = FileChip()
            chip.set_file(path)
            if self._current_mode() == 'decrypt':
                try:
                    with open(path, 'rb') as f:
                        head = f.read(8)
                except OSError:
                    head = b''
                if head[:4] == b'FSS3' and len(head) == 8:
                    if head[7] == fss3.CONTENT_MESSAGE:
                        chip.set_result('This is an encrypted message. Open it in Decrypt.')
                    elif head[7] == fss3.CONTENT_TEXT:
                        chip.set_result('This is an encrypted text. Open it in Decrypt.')
            chip.cleared.connect(lambda p=path: self._remove_file(p))
            self.files_list_layout.addWidget(chip)
            self._file_chips[path] = chip
            total_bytes += file_size
            added += 1
        self._update_files_count(skipped_cap + skipped_size, size_limit=skipped_size > 0)
        if added:
            self.status.setVisible(False)
        self._validate()

    def _remove_file(self, path: str):
        if path in self.selected_paths:
            self.selected_paths.remove(path)
        chip = self._file_chips.pop(path, None)
        if chip is not None:
            self.files_list_layout.removeWidget(chip)
            chip.deleteLater()
        self._update_files_count()
        self.status.setVisible(False)
        self._validate()

    def _clear_all_files(self):
        for chip in self._file_chips.values():
            self.files_list_layout.removeWidget(chip)
            chip.deleteLater()
        self._file_chips.clear()
        self.selected_paths.clear()
        self._update_files_count()
        self.status.clear()
        self.base64_row_widget.setVisible(False)
        self._last_data = None
        self._validate()

    def _update_files_count(self, not_loaded: int = 0, size_limit: bool = False):
        """Refresh the loaded / not-loaded counters. `not_loaded` is only
        non-zero right after a drop or selection that had files rejected;
        every other change (remove, clear, mode switch) resets it."""
        n = len(self.selected_paths)
        if n:
            self.files_count_label.setText(f'{n} file loaded' if n == 1 else f'{n} files loaded')
        else:
            self.files_count_label.setText('No files loaded' if not_loaded else '')
        text = (f'{not_loaded} file not loaded' if not_loaded == 1
                else f'{not_loaded} files not loaded' if not_loaded else '')
        if text and size_limit:
            text += (f' because the total size exceeds {format_size(MAX_FILE_SIZE)}')
        self.files_not_loaded_label.setText(text)
        self.files_count_label.setVisible(bool(self.files_count_label.text()))
        self.files_not_loaded_label.setVisible(bool(text))
        self.files_list_widget.setVisible(n > 0)
        self.files_actions_widget.setVisible(n > 0 or bool(text))
        self.files_not_loaded_label.style().unpolish(self.files_not_loaded_label)
        self.files_not_loaded_label.style().polish(self.files_not_loaded_label)
        self.clear_all_files_button.setVisible(n > 0)

    def _update_action_button_text(self):
        mode = self._current_mode()
        n = len(self.selected_paths)
        verb = 'Encrypt' if mode == 'encrypt' else 'Decrypt'
        noun = 'files' if n != 1 else 'file'
        self.action_button.setText(f'{verb} {noun}')

    def _validate(self):
        mode, method = self._current_mode(), self._current_method()
        ok = bool(self.selected_paths)
        if method == 'aes' and mode == 'encrypt':
            password_ok = self.aes_enc_password.refresh()
            ok = ok and password_ok
        elif ok and method == 'aes' and mode == 'decrypt':
            ok = bool(self.aes_dec_password.text())
        self._update_action_button_text()
        self.action_button.setEnabled(ok and self._thread is None)

    def _run(self):
        mode, method = self._current_mode(), self._current_method()
        if not self.selected_paths:
            return
        if method == 'rsa' and mode == 'encrypt' and not self.rsa_enc_key.has_key():
            self.status.show_error('Choose a contact or load the recipient’s public key first.')
            return
        if method == 'rsa' and mode == 'decrypt' and not self.rsa_dec_key.has_key():
            self.status.show_error('Load your private key first.')
            return
        if method == 'aes' and mode == 'encrypt' and not self.aes_enc_password.confirm_weak(self):
            return

        self.status.setVisible(False)
        self.base64_row_widget.setVisible(False)
        self.progress.setVisible(True)
        self.action_button.setEnabled(False)
        for chip in self._file_chips.values():
            chip.clear_result()
        self._run_queue = list(self.selected_paths)
        self._batch_total = len(self._run_queue)
        self._batch_results = []
        self._run_next_file()

    def _current_run_kwargs(self, filepath: str):
        mode, method = self._current_mode(), self._current_method()
        if mode == 'encrypt' and method == 'aes':
            return encrypt_file, dict(filepath=filepath, method='aes',
                                      password=self.aes_enc_password.text(),
                                      password_kind=self.aes_enc_password.kind())
        if mode == 'encrypt' and method == 'rsa':
            return encrypt_file, dict(filepath=filepath, method='rsa',
                                      public_key=self.rsa_enc_key.public_key,
                                      reference_in_name=self.reference_box.isChecked())
        if mode == 'decrypt' and method == 'aes':
            return decrypt_file, dict(filepath=filepath, method='aes',
                                      password=self.aes_dec_password.text())
        return decrypt_file, dict(filepath=filepath, method='rsa',
                                  key_file=self.rsa_dec_key.key_file,
                                  key_password=self.rsa_dec_password.text() or None)

    def _run_next_file(self):
        if not self._run_queue:
            self._finish_batch()
            return
        filepath = self._run_queue.pop(0)
        fn, kwargs = self._current_run_kwargs(filepath)
        self._file_started_at = time.monotonic()

        self._thread = QThread(self)
        self._worker = Worker(fn, kwargs)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.succeeded.connect(lambda result, p=filepath: self._on_file_success(p, result))
        self._worker.failed.connect(lambda message, p=filepath: self._on_file_failure(p, message))
        self._worker.succeeded.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._on_file_thread_done)
        self._thread.start()

    def _on_file_thread_done(self):
        self._thread = None
        self._worker = None
        self._run_next_file()

    def _cleanup_thread(self):
        self._thread = None
        self._worker = None
        self.progress.setVisible(False)
        self._validate()

    def _on_file_success(self, filepath: str, result: dict):
        data = result['data']
        suggested = result['suggested_path']
        fingerprint = result.get('fingerprint')
        audit = result.get('audit') or {}
        try:
            _write_atomic(suggested, data)
        except Exception as e:
            if audit:
                log_operation(audit['operation'], suggested, audit['method'], 'FAILED',
                              error='Output write failed',
                              additional=audit.get('additional', ''),
                              key_fingerprint=audit.get('key_fingerprint', ''))
            self._batch_results.append({
                'filename': os.path.basename(filepath), 'path': filepath, 'ok': False,
                'detail': f'The operation succeeded but the result could not be saved: {e}',
            })
            return
        if audit:
            log_operation(audit['operation'], suggested, audit['method'], 'SUCCESS',
                          file_hash=audit.get('file_hash', ''),
                          additional=audit.get('additional', ''),
                          key_fingerprint=audit.get('key_fingerprint', ''))
        also_saved, extra_error = [], ''
        for extra_name, extra_data in result.get('extra_outputs') or []:
            try:
                extra_path = suggest_output_path(extra_name)
                _write_atomic(extra_path, extra_data)
                also_saved.append(os.path.basename(extra_path))
            except Exception as e:
                extra_error = f'Could not save {extra_name}: {e}'
        self._last_data = data
        self._last_saved_path = suggested
        self._base64_source_path = suggested if result.get('base64_path') else ''
        self._base64_target_path = result.get('base64_path') or ''
        mode = self._current_mode()
        if mode == 'encrypt' and self._current_method() == 'rsa':
            self.rsa_enc_key.show_fingerprint(fingerprint)
        elif mode == 'decrypt' and self._current_method() == 'rsa':
            self.rsa_dec_key.show_fingerprint(fingerprint)
        elapsed = max(0.0, time.monotonic() - self._file_started_at)
        detail_bits = []
        if fingerprint:
            detail_bits.append(f'Key SHA-256 fingerprint: {display_fingerprint(fingerprint)}')
        try:
            source_size = os.path.getsize(filepath)
            detail_bits.append(
                f'Original size: {format_size(source_size)}, result size: {format_size(len(data))}, time: {elapsed:.2f} s')
        except OSError:
            pass
        if also_saved:
            detail_bits.append('Other files saved from this message: ' + ', '.join(also_saved))
        if extra_error:
            detail_bits.append(extra_error)
        self._batch_results.append({
            'filename': os.path.basename(filepath), 'path': filepath, 'ok': not extra_error,
            'saved_to': suggested, 'detail': ', '.join(detail_bits),
        })

    def _on_file_failure(self, filepath: str, message: str):
        self._batch_results.append({
            'filename': os.path.basename(filepath), 'path': filepath, 'ok': False,
            'detail': message,
        })
        method = self._current_method()
        # With several files the error may only concern some of them, so it is
        # reported per file (and in the summary) instead of under the key field.
        if method == 'rsa' and self._batch_total == 1:
            picker = self.rsa_enc_key if self._current_mode() == 'encrypt' else self.rsa_dec_key
            if 'key' in message.lower():
                picker.show_error(message)

    def _finish_batch(self):
        self.progress.setVisible(False)
        results = self._batch_results
        total = len(results)
        ok_count = sum(1 for r in results if r['ok'])
        mode = self._current_mode()
        verb = 'encrypted' if mode == 'encrypt' else 'decrypted'

        if total == 1:
            r = results[0]
            if r['ok']:
                title = 'File encrypted' if mode == 'encrypt' else 'File decrypted'
                detail = r.get('detail', '')
                if mode == 'decrypt':
                    detail = (detail + '\n' if detail else '') + DECRYPTED_REMINDER
                self.status.show_success(title, r.get('saved_to', ''), detail)
                self.base64_row_widget.setVisible(False)
                self.export_base64_button.setEnabled(bool(self._base64_target_path))
                self.export_base64_button.setText('Export Base64 copy')
            else:
                self.status.show_error(r['detail'])
        else:
            lines = [f"{'✓' if r['ok'] else '✗'} {r['filename']}"
                     + (f": {r['detail']}" if r['detail'] else '') for r in results]
            detail_text = '\n'.join(lines)
            if ok_count:
                title = (f'{total} files {verb}' if ok_count == total else
                         f'{ok_count} of {total} files {verb}, {total - ok_count} failed')
                if mode == 'decrypt':
                    detail_text += '\n' + DECRYPTED_REMINDER
                # A trailing separator makes Open folder target the folder itself.
                folder = ENCRYPTED_DIR if mode == 'encrypt' else DECRYPTED_DIR
                self.status.show_success(title, os.path.join(folder, ''), detail_text)
                if ok_count != total:
                    self.status.setProperty('state', 'error')
                    self.status._restyle()
            else:
                self.status.show_error(f'All {total} operations failed\n\n{detail_text}')

        # Files that were processed successfully leave the list (their results
        # are saved and summarised above); files that failed stay loaded so the
        # user can retry them. The password / key are deliberately kept
        # loaded until "Clear all", so more files can reuse them.
        for r in results:
            if r['ok']:
                self._drop_file_from_list(r.get('path', ''))
            else:
                chip = self._file_chips.get(r.get('path', ''))
                if chip is not None:
                    chip.set_result('✗ ' + r['detail'])
        self._update_files_count()
        self._validate()

    def _drop_file_from_list(self, path: str):
        """Remove a file from the loaded list without touching the result view."""
        if path in self.selected_paths:
            self.selected_paths.remove(path)
        chip = self._file_chips.pop(path, None)
        if chip is not None:
            self.files_list_layout.removeWidget(chip)
            chip.deleteLater()

    def _clear_result(self):
        # Reset only the result/status view. The loaded files and any
        # password/key are left untouched.
        self.status.clear()
        self.base64_row_widget.setVisible(False)
        self._last_data = None

    def _end_session(self):
        # Full reset: both Encrypt's and Decrypt's file lists, the result
        # view, and every password/key field. Files already saved to disk
        # are never touched — this only clears what's on screen.
        self._paths_by_mode['encrypt'].clear()
        self._paths_by_mode['decrypt'].clear()
        for chip in self._file_chips.values():
            self.files_list_layout.removeWidget(chip)
            chip.deleteLater()
        self._file_chips = {}
        self._update_files_count()
        self.status.clear()
        self.base64_row_widget.setVisible(False)
        self._last_data = None
        self._last_saved_path = ''
        self.aes_enc_password.clear()
        self.aes_dec_password.clear()
        self.rsa_dec_password.clear()
        self.rsa_enc_key.clear()
        self.rsa_dec_key.clear()
        self._validate()

    def _export_base64(self):
        if (self._thread is not None or not self._base64_source_path
                or not self._base64_target_path):
            return
        output_path, _ = QFileDialog.getSaveFileName(
            self, 'Save Base64 copy as', self._base64_target_path,
            'Base64 encrypted file (*.b64);;All files (*)')
        if not output_path:
            return
        self.export_base64_button.setEnabled(False)
        self.export_base64_button.setText('Exporting…')
        self.progress.setVisible(True)
        self.action_button.setEnabled(False)
        self._thread = QThread(self)
        self._worker = Worker(export_base64_copy, {
            'source_path': self._base64_source_path,
            'output_path': output_path,
        })
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.succeeded.connect(self._on_base64_success)
        self._worker.failed.connect(self._on_base64_failure)
        self._worker.succeeded.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._cleanup_thread)
        self._thread.start()

    def _on_base64_success(self, result: dict):
        path = result['path']
        current = self.status.detail_label.text().strip()
        message = f'Base64 copy: {path}'
        self.status.detail_label.setText(f'{current}\n{message}'.strip())
        self.status.detail_label.setVisible(True)
        self.export_base64_button.setText('Base64 exported')
        self.export_base64_button.setEnabled(False)
        log_operation('EXPORT_BASE64', path, 'BASE64', 'SUCCESS',
                      additional='export_base64_copy (gui)')

    def _on_base64_failure(self, message: str):
        current = self.status.detail_label.text().strip()
        error = f'Base64 export failed: {message}'
        self.status.detail_label.setText(f'{current}\n{error}'.strip())
        self.status.detail_label.setVisible(True)
        self.export_base64_button.setText('Retry Base64 export')
        self.export_base64_button.setEnabled(True)


class PageSwitch(QWidget):
    """Like QStackedWidget (addWidget / setCurrentWidget / currentWidget), but only the
    current page is in the layout, so the height always fits what is shown."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(0)
        self._pages = []
        self._current = None
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)

    def addWidget(self, page: QWidget):
        # Never squeezed below what the page needs: when the window is short the page
        # scrolls instead of shrinking (the cause of the "narrowed" Password/Keys box).
        page.setSizePolicy(page.sizePolicy().horizontalPolicy(), QSizePolicy.Policy.Minimum)
        self._pages.append(page)
        self._layout.addWidget(page)
        page.setVisible(self._current is None)
        if self._current is None:
            self._current = page

    def setCurrentWidget(self, page: QWidget):
        for p in self._pages:
            p.setVisible(p is page)
        self._current = page

    def currentWidget(self):
        return self._current


class ChatTextPanel(QWidget):
    """The Encrypt page (role 'encrypt') and the Decrypt page (role 'decrypt')."""

    def __init__(self, role: str = 'decrypt', parent=None):
        super().__init__(parent)
        self.role = role
        self._thread: Optional[QThread] = None
        self._worker: Optional[Worker] = None
        self._last_data: Optional[bytes] = None
        self._last_suggested_name: Optional[str] = None
        self._running_mode = 'encrypt'
        self._running_method = 'aes'
        self._running_input = ''
        self._sensitive_clipboard_value: Optional[str] = None
        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setSingleShot(True)
        self._clipboard_timer.timeout.connect(self._clear_sensitive_clipboard)
        app = QApplication.instance()
        if app is not None:
            app.aboutToQuit.connect(self._clear_sensitive_clipboard)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 14)
        root.setSpacing(8)

        encrypt_role = role == 'encrypt'
        heading = QLabel('Encrypt' if encrypt_role else 'Decrypt')
        heading.setObjectName('panelHeading')
        root.addWidget(heading)

        subtitle = QLabel(
            '<b>Encrypt a message, one or more files, or both. Only someone with the password or '
            'the correct private key can open them.</b>' if encrypt_role else
            '<b>Decrypt a text or a file you received. Paste the encrypted text, or drop the '
            'file or the email.</b>')
        subtitle.setObjectName('panelSubheading')
        subtitle.setWordWrap(True)
        root.addWidget(subtitle)

        self.credentials_warning = QLabel(
            '⚠ If you lose the password or the private key, the data cannot be recovered. There '
            'is no backdoor and no master key.' + (
                ' Share a password only through a secure channel and never together with the '
                'encrypted content.' if encrypt_role else ''))
        self.credentials_warning.setObjectName('fieldNote')
        self.credentials_warning.setProperty('state', 'weak')
        self.credentials_warning.setWordWrap(True)
        root.addWidget(self.credentials_warning)
        self.credentials_warning.style().unpolish(self.credentials_warning)
        self.credentials_warning.style().polish(self.credentials_warning)
        # The warning is for whoever chooses the password or the key: not needed to decrypt.
        self.credentials_warning.setVisible(encrypt_role)

        self.autosave_note = collapsible_note(
            'Steps\n'
            '1. Enter a message, add files, or do both. You can add up to 5 files, with a total '
            'size of 1 GB.\n'
            '2. Choose how to protect the content.\n'
            '   • Password. The recipient needs the same password. Share it through a secure '
            'channel, for example by phone.\n'
            '   • Keys. Choose a contact or load the recipient’s public key. Only the matching '
            'private key can open the content.\n'
            '3. Press Encrypt.\n\n'
            'After encryption\n'
            '• If you encrypt only a message, you get a block of encrypted text. Copy the whole '
            'block, including the BEGIN and END lines, into an email or a chat. The program does '
            'not save it.\n'
            '• If you add files, with or without a message, you get one .fss3 file in the '
            'encrypted folder. Attach it to your email. If a service accepts only text, use '
            '“Export Base64 copy” to create a text version of the file.\n\n'
            'To encrypt several files separately, use Multi Files.' if encrypt_role else
            'Steps\n'
            '1. Paste the encrypted text or load the file you received. You can also paste a '
            'whole email or load an email file (.eml or Outlook .msg). Text copied from a '
            'QRVaultLink QR code or from SonarLink also works.\n'
            '2. Enter the password or load your private key.\n'
            '3. Press Decrypt.\n'
            '\n'
            'What the program reads in an email\n'
            '• The encrypted blocks in the text, which start with a BEGIN line and finish with '
            'an END line.\n'
            '• The encrypted attachments, such as .fss3 and .b64 files. You do not need to save '
            'them first.\n'
            '• If there are several, the program uses the first one and tells you. To open a '
            'different one, press “Choose another…”. Blocks in the text come before '
            'attachments.\n'
            '\n'
            'After decryption\n'
            '• The message appears on the screen. To keep a copy, use “Save decrypted text…”.\n'
            '• Files appear below the message. Save them one by one, or use “Save all…” to save '
            'everything in one folder.\n'
            '• The program writes nothing to disk until you save it.\n'
            '\n'
            'The program warns you before it saves files that may contain programs or macros. '
            'It does not scan files for viruses, so open only files you expect. To decrypt '
            'several files at once, use Multi Files.')
        root.addWidget(self.autosave_note)


        input_buttons = QHBoxLayout()
        input_buttons.addStretch(1)
        paste_button = QPushButton('Paste')
        paste_button.clicked.connect(self._paste_input)
        input_buttons.addWidget(paste_button)
        self.load_button = load_button = QPushButton('Load encrypted file or email…')
        load_button.clicked.connect(self._load_from_file)
        input_buttons.addWidget(load_button)
        self.add_file_button = QPushButton('Add files…')
        self.add_file_button.clicked.connect(self._choose_attachments)
        input_buttons.addWidget(self.add_file_button)
        clear_button = QPushButton('Clear')
        clear_button.clicked.connect(self._clear_input)
        input_buttons.addWidget(clear_button)
        root.addLayout(input_buttons)

        # A binary .fss3 file loaded for decryption (a message with attachments).
        self._loaded_file: Optional[str] = None
        self._loaded_content: Optional[bytes] = None      # attachment taken from an e-mail
        self.loaded_chip = FileChip(badge='FSS3')
        self.loaded_chip.cleared.connect(self._unload_file)
        root.addWidget(self.loaded_chip)

        self.input_edit = QPlainTextEdit()
        self.input_edit.setPlaceholderText(
            'Enter the text to encrypt, or paste the text to decrypt.')
        self.input_edit.setMinimumHeight(85)
        accept_file_drops(self.input_edit.viewport(), self._load_dropped_files)
        root.addWidget(self.input_edit)
        self.eml_note = eml_note = QLabel(
            'When you load an email (.eml or Outlook .msg), the program looks only for '
            'encrypted text and encrypted attachments. To encrypt a whole email, add the email '
            'file in Encrypt.')
        eml_note.setObjectName('fieldNote')
        eml_note.setWordWrap(True)
        root.addWidget(eml_note)

        # Several encrypted items in one e-mail or pasted text: the first is used, unless
        # the user chooses another one here.
        self._found_items: list = []
        self._using_item = False
        self.found_row = QWidget()
        self.found_row.setObjectName('transparentRow')
        found_layout = QHBoxLayout(self.found_row)
        found_layout.setContentsMargins(0, 0, 0, 0)
        self.found_label = QLabel('')
        self.found_label.setObjectName('fieldNote')
        self.found_label.setProperty('state', 'weak')
        self.found_label.setWordWrap(True)
        found_layout.addWidget(self.found_label, 1)
        found_button = QPushButton('Choose another…')
        found_button.clicked.connect(self._choose_item)
        found_layout.addWidget(found_button)
        self.found_row.setVisible(False)
        root.addWidget(self.found_row)

        # ---- the file that travels with the text (Encrypt): shown right under the box ----
        self._attachments: list = []
        self.attach_frame = QWidget()
        attach_layout = QVBoxLayout(self.attach_frame)
        attach_layout.setContentsMargins(0, 0, 0, 0)
        attach_layout.setSpacing(4)
        self.attach_list = QVBoxLayout()
        self.attach_list.setSpacing(4)
        attach_layout.addLayout(self.attach_list)
        self.attach_note = QLabel('')
        self.attach_note.setObjectName('fieldNote')
        self.attach_note.setWordWrap(True)
        attach_layout.addWidget(self.attach_note)
        accept_file_drops(self.attach_frame, self._add_attachments)
        root.addWidget(self.attach_frame)

        method_row = QHBoxLayout()
        method_label = QLabel('Method')
        method_label.setObjectName('fieldLabel')
        self.method_combo = QComboBox()
        self.method_combo.addItem('Password', 'aes')
        self.method_combo.addItem('Keys', 'rsa')
        method_row.addWidget(method_label)
        method_row.addWidget(self.method_combo, 1)
        method_row.addWidget(segmented_for_combo(self.method_combo))
        method_row.addStretch(1)
        root.addLayout(method_row)

        self.key_stack = PageSwitch()
        self.aes_page = self._build_aes_page()
        self.rsa_page = self._build_rsa_page()
        self.key_stack.addWidget(self.aes_page)
        self.key_stack.addWidget(self.rsa_page)
        root.addWidget(self.key_stack)

        actions = QHBoxLayout()
        self.encrypt_button = QPushButton('Encrypt')
        self.decrypt_button = QPushButton('Decrypt')
        for button in (self.encrypt_button, self.decrypt_button):
            button.setObjectName('primaryButton')
            button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.encrypt_button.clicked.connect(lambda: self._run('encrypt'))
        self.decrypt_button.clicked.connect(lambda: self._run('decrypt'))
        actions.addWidget(self.encrypt_button)
        actions.addWidget(self.decrypt_button)
        root.addLayout(actions)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setVisible(False)
        root.addWidget(self.progress)

        self.result_box = QWidget()
        result_box_layout = QVBoxLayout(self.result_box)
        result_box_layout.setContentsMargins(0, 0, 0, 0)
        result_box_layout.setSpacing(8)
        result_row = QHBoxLayout()
        self.result_label = QLabel('Result')
        self.result_label.setObjectName('fieldLabel')
        result_row.addWidget(self.result_label)
        result_row.addStretch(1)
        self.copy_result = QPushButton('Copy result')
        self.copy_result.clicked.connect(self._copy_result)
        clear_result_button = QPushButton('Clear')
        clear_result_button.clicked.connect(self._clear_result)
        result_row.addWidget(self.copy_result)
        result_row.addWidget(clear_result_button)
        result_box_layout.addLayout(result_row)
        clear_result_note = QLabel(
            'Clear removes only the result shown here. Files on disk are not deleted.')
        clear_result_note.setObjectName('fieldNote')
        clear_result_note.setWordWrap(True)
        clear_result_note.setAlignment(Qt.AlignmentFlag.AlignRight)
        result_box_layout.addWidget(clear_result_note)

        self.result_edit = QPlainTextEdit()
        self.result_edit.setReadOnly(True)
        self.result_edit.setMinimumHeight(80)
        result_box_layout.addWidget(self.result_edit)
        save_text_row = QHBoxLayout()
        save_text_row.addStretch(1)
        self.save_text_button = QPushButton('Save decrypted text…')
        self.save_text_button.clicked.connect(self._save_as)
        self.save_text_button.setVisible(False)
        save_text_row.addWidget(self.save_text_button)
        result_box_layout.addLayout(save_text_row)
        root.addWidget(self.result_box)

        # ---- attachments received (decrypted, in memory until saved or cleared) ----
        self._received: list = []
        self.received_frame = QFrame()
        self.received_frame.setObjectName('card')
        received_layout = QVBoxLayout(self.received_frame)
        received_layout.setSpacing(6)
        self.received_label = QLabel('Attached files')
        self.received_label.setObjectName('fieldLabel')
        received_layout.addWidget(self.received_label)
        self.received_list = QVBoxLayout()
        self.received_list.setSpacing(4)
        received_layout.addLayout(self.received_list)
        received_note = QLabel('Nothing is saved until you choose “Save…”. Saved files are not '
                               'encrypted. File Secure Suite does not scan files for viruses, so '
                               'open only files you expect.')
        received_note.setObjectName('fieldNote')
        received_note.setWordWrap(True)
        received_layout.addWidget(received_note)
        self.received_frame.setVisible(False)
        root.addWidget(self.received_frame)

        self.status = StatusStrip()
        self.status.save_as_button.clicked.connect(self._save_all)
        self.status.save_as_button.setText('Save all…')
        root.addWidget(self.status)

        end_session_row = QHBoxLayout()
        end_session_row.addStretch(1)
        self.end_session_button = QPushButton('Clear all')
        self.end_session_button.clicked.connect(self._end_session)
        end_session_row.addWidget(self.end_session_button)
        root.addLayout(end_session_row)
        self.end_session_note = end_session_note = QLabel(
            'Clears the text, the files, the result, the password and the keys on this page. '
            'Saved files and contacts are not deleted.')
        end_session_note.setObjectName('fieldNote')
        end_session_note.setWordWrap(True)
        end_session_note.setAlignment(Qt.AlignmentFlag.AlignRight)
        root.addWidget(end_session_note)

        self.method_combo.currentIndexChanged.connect(self._sync_method)
        self.input_edit.textChanged.connect(self._on_input_changed)
        self.chat_password.changed.connect(self._validate)
        self.public_key.changed.connect(self._validate)
        self.private_key.changed.connect(self._validate)
        # Removing the private key also wipes the password typed for it.
        self.private_key.clear_button.clicked.connect(self.private_password.clear)
        self.private_password.edit.textChanged.connect(self._validate)
        self._apply_role()
        self._sync_method()

    def _build_aes_page(self) -> QWidget:
        page = QFrame()
        page.setObjectName('card')
        layout = QVBoxLayout(page)
        self.aes_note = note = QLabel('The recipient needs the same password. Share it through a '
                                      'secure channel and never in the same email.')
        note.setObjectName('fieldNote')
        note.setWordWrap(True)
        note.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        layout.addWidget(note)
        self.chat_password = PasswordChooser('Password', confirm=self.role == 'encrypt')
        layout.addWidget(self.chat_password)
        return page

    def _build_rsa_page(self) -> QWidget:
        page = QFrame()
        page.setObjectName('card')
        layout = QVBoxLayout(page)
        layout.setSpacing(8)

        self.send_label = send_label = QLabel('Recipient’s public key')
        send_label.setObjectName('fieldLabel')
        layout.addWidget(send_label)
        self.public_key = KeyPicker(
            'Load public key…', 'Choose the recipient’s public key', mode='public', contacts=True)
        layout.addWidget(self.public_key)
        self.reference_box, self.reference_note = key_reference_option()
        layout.addWidget(self.reference_box)
        layout.addWidget(self.reference_note)

        self.receive_label = receive_label = QLabel('Your private key')
        receive_label.setObjectName('fieldLabel')
        layout.addWidget(receive_label)
        self.private_key = KeyPicker(
            'Load private key…', 'Choose your private key', mode='private')
        layout.addWidget(self.private_key)
        self.pw_label = pw_label = QLabel('Private key password')
        pw_label.setObjectName('fieldLabel')
        layout.addWidget(pw_label)
        self.private_password = PasswordField('Private key password')
        layout.addWidget(self.private_password)
        return page

    def _method(self) -> str:
        return self.method_combo.currentData()

    def _sync_method(self, *_):
        current = self.aes_page if self._method() == 'aes' else self.rsa_page
        self.key_stack.setCurrentWidget(current)
        self.status.setVisible(False)
        self._validate()

    def _validate(self):
        has_text = bool(self.input_edit.toPlainText().strip())
        loaded = self._loaded_file is not None
        to_encrypt = (has_text or bool(self._attachments)) and not loaded
        to_decrypt = has_text or loaded
        if self._method() == 'aes':
            has_password = bool(self.chat_password.text())
            password_ok = self.chat_password.refresh()
            can_encrypt = to_encrypt and password_ok
            can_decrypt = to_decrypt and has_password
        else:
            can_encrypt, can_decrypt = to_encrypt, to_decrypt
        idle = self._thread is None
        self.encrypt_button.setEnabled(can_encrypt and idle)
        self.decrypt_button.setEnabled(can_decrypt and idle)

    def _convert_ecosystem_text(self, value: str) -> str:
        """Decrypt: SonarLink packets or a QRVaultLink QR text pasted in the box become the
        FSS3 block they carry (or, if not encrypted, their content is shown)."""
        if self.role != 'decrypt' or 'FSS3' in value[:4] or fss3.MESSAGE_BEGIN in value:
            return value
        try:
            eco = eco_parse(value, allow_fss2=True)
        except EcoTextError as e:
            self.status.show_error(str(e))
            return value
        if eco is None:
            return value
        if 'container' in eco and eco['container'][:4] == b'FSS2':
            old = base64.b64encode(eco['container']).decode('ascii')
            self.input_edit.blockSignals(True)
            self.input_edit.setPlainText(old)
            self.input_edit.blockSignals(False)
            if LEGACY_LOADED:
                self.status.show_note(f'Converted from {eco["source"]} (old FSS2 format)',
                                      f'The {eco["source"]} text contains content encrypted in the old FSS2 '
                                      'format. Enter the password or load the old private key, '
                                      'then press Decrypt.')
            else:
                self.status.show_error(str(_legacy_unavailable(eco['container'], 'content')))
            return old
        if 'container' in eco:
            armor = fss3.container_to_armor(eco['container'])
            self.input_edit.blockSignals(True)
            self.input_edit.setPlainText(armor)
            self.input_edit.blockSignals(False)
            self.status.show_note(f'Converted from {eco["source"]}',
                                  f'The {eco["source"]} text was converted to an FSS3 block. Enter the '
                                  'password and press Decrypt.')
            return armor.strip()
        if eco['file']:
            self.status.show_note(f'Not encrypted ({eco["source"]})',
                                  f'This is the file “{eco["name"]}” ({len(eco["plain"])} bytes) and it is not encrypted. '
                                  f'Open it with {eco["source"]}.')
        else:
            text = eco['plain'].decode('utf-8', errors='replace')
            self.status.show_note(f'Not encrypted ({eco["source"]})',
                                  text if len(text) <= 4000 else text[:4000] + '…')
        return value

    def _on_input_changed(self):
        if self.role == 'decrypt' and not self._using_item:
            text = self.input_edit.toPlainText()
            items = encrypted_blocks(text)[0] if text.count(fss3.MESSAGE_BEGIN) > 1 else []
            self._set_items(items if len(items) > 1 else [])
            if items:                      # the first block is damaged: use the first valid one
                try:
                    fss3.container_from_text(text[text.index(fss3.MESSAGE_BEGIN):])
                except fss3.FSS3Error:
                    self._use_item(items, 0)
                    return
        value = self._convert_ecosystem_text(self.input_edit.toPlainText().strip())
        if len(value) >= MIN_ENCRYPTED_SIZE:
            try:
                generation = fss3.detect_generation(value)
                if generation == 'FSS3':
                    info = fss3.inspect(fss3.container_from_text(value))
                    detected = 'aes' if info.mode == fss3.MODE_PASSWORD else 'rsa'
                elif generation in ('FSS1', 'FSS2') and LEGACY_LOADED:
                    detected = core.detect_payload_format(core.decode_container(value.encode('ascii')))
                else:
                    detected = None
            except (UnicodeEncodeError, ValueError):
                detected = None
            if detected in ('aes', 'rsa'):
                index = self.method_combo.findData(detected)
                if index >= 0:
                    self.method_combo.setCurrentIndex(index)
        self._validate()

    def _run(self, mode: str):
        self._running_mode = mode
        self._running_method = self._method()
        self._running_input = self.input_edit.toPlainText()
        if self._running_method == 'rsa' and mode == 'encrypt' and not self.public_key.has_key():
            self.status.show_error('Choose a contact or load the recipient’s public key first.')
            return
        if self._running_method == 'rsa' and mode == 'decrypt' and not self.private_key.has_key():
            self.status.show_error('Load your private key first.')
            return
        if (mode == 'encrypt' and self._running_method == 'aes'
                and not self.chat_password.confirm_weak(self)):
            return
        if mode == 'encrypt' and self._running_method == 'aes':
            fn = encrypt_text
            kwargs = {'text': self._running_input, 'method': 'aes',
                      'password': self.chat_password.text(),
                      'password_kind': self.chat_password.kind()}
        elif mode == 'encrypt':
            fn = encrypt_text
            kwargs = {'text': self._running_input, 'method': 'rsa',
                      'public_key': self.public_key.public_key}
        elif self._running_method == 'aes':
            fn = decrypt_text
            kwargs = {'text': self._running_input, 'method': 'aes',
                      'password': self.chat_password.text()}
        else:
            fn = decrypt_text
            kwargs = {'text': self._running_input, 'method': 'rsa',
                      'key_file': self.private_key.key_file,
                      'key_password': self.private_password.text() or None}
        if mode == 'encrypt' and self._attachments and (self._running_input.strip()
                                                        or len(self._attachments) > 1):
            fn = encrypt_message
            kwargs['attachment_paths'] = list(self._attachments)
        elif mode == 'encrypt' and self._attachments:
            fn = encrypt_single_file
            kwargs['path'] = self._attachments[0]
        elif mode == 'decrypt' and self._loaded_file is not None:
            fn = decrypt_message_file
            kwargs.pop('text')
            kwargs['path'] = self._loaded_file
            kwargs['content'] = self._loaded_content
        if fn in (encrypt_message, encrypt_single_file):
            kwargs['reference_in_name'] = self.reference_box.isChecked()

        self.status.setVisible(False)
        self.progress.setVisible(True)
        self.encrypt_button.setEnabled(False)
        self.decrypt_button.setEnabled(False)
        self._thread = QThread(self)
        self._worker = Worker(fn, kwargs)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.succeeded.connect(self._on_success)
        self._worker.failed.connect(self._on_failure)
        self._worker.succeeded.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._cleanup)
        self._thread.start()

    def _cleanup(self):
        self._thread = None
        self._worker = None
        self.progress.setVisible(False)
        self._validate()

    def _on_success(self, result: dict):
        self._clear_received()
        self.b64_button.setVisible(False)
        self._show_result_box(not result.get('message'))
        if result.get('message'):
            self._on_message_encrypted(result)
            self._b64_source = result['saved_path']
            self.b64_button.setVisible(True)
            self.b64_button.setText('Export Base64 copy')
            return
        self._last_data = result['data']
        self._last_suggested_name = os.path.basename(result['suggested_path'])
        self.result_edit.setPlainText(result['display'])
        self.copy_result.setVisible(bool(result['display']))
        self._show_received(result.get('attachments') or [])
        encrypted = self._running_mode == 'encrypt'
        if not encrypted:
            has_text = bool(result['display'])
            files = result.get('attachments') or []
            self.result_label.setText('Decrypted text' if has_text
                                      else 'No text. The decrypted file is shown below.')
            self.copy_result.setText('Copy decrypted text')
            self.save_text_button.setVisible(has_text)
            details = []
            if result.get('fingerprint'):
                details.append('Key SHA-256 fingerprint: '
                               + display_fingerprint(result['fingerprint']))
            parts = (['the text'] if has_text else []) + (
                [f'{len(files)} file' + ('s' if len(files) > 1 else '')] if files else [])
            if files:
                details.append('Nothing is saved yet. “Save all…” saves ' + ' and '.join(parts)
                               + ' without encryption in a folder you choose. You can also save '
                                 'each file with its own button.')
            else:
                details.append('Nothing is saved yet. Use “Save decrypted text…” to save the '
                               'text without encryption.')
            if files and has_text:
                title = 'Message decrypted'
            elif files:
                title = 'File decrypted' if len(files) == 1 else 'Files decrypted'
            else:
                title = 'Text decrypted'
            self.status.show_success(title, '', '\n'.join(details))
            self._show_saved_path(False)
            self.status.save_as_button.setText('Save all…')
            self.status.save_as_button.setVisible(bool(files))      # only text: not needed
            self.status.path_row_widget.setVisible(bool(files))
            return
        self.result_label.setText(
            'Encrypted text to copy into your email, document or app' if encrypted
            else 'Decrypted text')
        self.copy_result.setText('Copy encrypted text' if encrypted else 'Copy decrypted text')
        details = []
        if result.get('fingerprint'):
            details.append('Key SHA-256 fingerprint: ' + display_fingerprint(result['fingerprint']))
        if encrypted:
            details.append('Copy the whole block, including the BEGIN and END lines, into your '
                           'email or document. The text is not saved.')
        else:
            details.append(('The text is not saved. “Save decrypted text…” saves it without '
                            'encryption.'))
        title = 'Text encrypted' if encrypted else 'Text decrypted'
        self.status.show_success(title, '' if encrypted else result['suggested_path'],
                                 '\n'.join(details))
        # Only a decrypted text can be saved; the encrypted one is copied.
        self.status.save_as_button.setVisible(not encrypted)
        self.status.path_row_widget.setVisible(not encrypted)

    def _on_failure(self, message: str):
        # Don't leave the previous operation's result on screen next to an error.
        self._clear_result()
        self.status.show_error(message)

    # ---- Encrypt / Decrypt roles (3.2.1) -----------------------------------------------------
    def _apply_role(self):
        encrypt = self.role == 'encrypt'
        self.encrypt_button.setVisible(encrypt)
        self.decrypt_button.setVisible(not encrypt)
        self.load_button.setVisible(not encrypt)
        self.eml_note.setVisible(not encrypt)
        self.add_file_button.setVisible(encrypt)
        for widget in (self.send_label, self.public_key, self.reference_box,
                       self.reference_note):
            widget.setVisible(encrypt)
        for widget in (self.receive_label, self.private_key, self.pw_label, self.private_password):
            widget.setVisible(not encrypt)
        self.b64_button = QPushButton('Export Base64 copy')
        self.b64_button.clicked.connect(self._export_base64)
        self.b64_button.setVisible(False)
        self._b64_source = ''
        self.status.path_row_widget.layout().addWidget(self.b64_button)
        self._show_result_box(False)
        if encrypt:
            self.input_edit.setPlaceholderText(
                'Enter or paste your message here. To add files, drag them into this box or use '
                '“Add files…”.')
            self.end_session_note.setText('Clears the text, the files, the result, the password '
                                          'and the keys on this page. Saved files and contacts '
                                          'are not deleted.')
        else:
            self.chat_password.set_entry_only()
            self.aes_note.setText('Enter the password used for encryption. It stays in the field '
                                  'until you clear it.')
            self.input_edit.setPlaceholderText(
                'Paste the encrypted text or a whole email, or drop a .fss3, .b64, .txt, .eml or '
                '.msg file here.')
            self.end_session_note.setText('Clears the text, the result, the password and the '
                                          'keys on this page. Saved files are not deleted.')
        self._refresh_attachments()

    def _show_result_box(self, show: bool):
        self.result_box.setVisible(show or self.role != 'encrypt')

    def _export_base64(self):
        if not self._b64_source:
            return
        default_path = self._b64_source + '.b64'
        path, _ = QFileDialog.getSaveFileName(self, 'Save Base64 copy as', default_path,
                                              'Base64 encrypted file (*.b64);;All files (*)')
        if not path:
            return
        try:
            export_base64_copy(self._b64_source, path)
        except Exception as e:
            self.status.show_error(f'Base64 export failed: {e}')
            return
        log_operation('EXPORT_BASE64', path, 'BASE64', 'SUCCESS', additional='export_base64_copy (gui)')
        self.status.detail_label.setText(self.status.detail_label.text()
                                         + f'\nBase64 copy: {path}')
        _flash_button_text(self.b64_button, 'Base64 saved')

    # ---- attachments (3.2.0) ----------------------------------------------------------------
    def _choose_attachments(self):
        paths, _ = QFileDialog.getOpenFileNames(self, 'Add files', APP_DIR, 'All files (*)')
        if paths:
            self._add_attachments(paths)

    def _add_attachments(self, paths: list):
        if self.role == 'encrypt':
            # Like an e-mail: files are added (not replaced), up to 5 and 1 GiB together.
            total = sum(self._size_of(p) for p in self._attachments)
            problem = ''
            for path in paths:
                path = os.path.abspath(path)
                if path in self._attachments or not os.path.isfile(path):
                    continue
                if len(self._attachments) >= fss3.MAX_MESSAGE_ATTACHMENTS:
                    problem = (f'A message can contain up to {fss3.MAX_MESSAGE_ATTACHMENTS} files. The other files were not '
                               'added. To send more, put them in a .zip file or use Multi Files.')
                    break
                size = self._size_of(path)
                if total + size > MAX_FILE_SIZE:
                    problem = (f'{os.path.basename(path)} was not added because the total size would exceed {format_size(MAX_FILE_SIZE)}.')
                    continue
                self._attachments.append(path)
                total += size
            if problem:
                self.status.show_error(problem)
            else:
                self.clear_transient_error()
            self._refresh_attachments()
            return
        if self._loaded_file is not None:
            self.status.show_error('Remove the loaded encrypted file with ✕ before adding files '
                                   'to send.')
            return
        too_many = False
        for path in paths:
            path = os.path.abspath(path)
            if path in self._attachments:
                continue
            if len(self._attachments) >= fss3.MAX_MESSAGE_ATTACHMENTS:
                too_many = True
                break
            self._attachments.append(path)
        if too_many:
            self.status.show_error(
                f'You can add up to {fss3.MAX_MESSAGE_ATTACHMENTS} files. The other files were not added. To send more, put '
                'them in a .zip file first.')
        else:
            self.clear_transient_error()
        self._refresh_attachments()

    @staticmethod
    def _size_of(path: str) -> int:
        try:
            return os.path.getsize(path)
        except OSError:
            return 0

    def _remove_attachment(self, path: str):
        if path in self._attachments:
            self._attachments.remove(path)
        self._refresh_attachments()

    def _refresh_attachments(self):
        while self.attach_list.count():
            item = self.attach_list.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        for path in self._attachments:
            chip = FileChip(badge='FILE')
            chip.set_file(path)
            chip.cleared.connect(lambda p=path: self._remove_attachment(p))
            self.attach_list.addWidget(chip)
        total = 0
        for path in self._attachments:
            try:
                total += os.path.getsize(path)
            except OSError:
                pass
        count = len(self._attachments)
        self.attach_note.setText(
            (f'{count} files' if count > 1 else '1 file') + f', {format_size(total)}. Your message and the files are '
                                                            'encrypted together in one .fss3 file. '
                                                            'Use ✕ to remove a file. The limit is '
                                                            f'{fss3.MAX_MESSAGE_ATTACHMENTS} files and 1 GB in total.')
        self.attach_frame.setVisible(self.role == 'encrypt' and bool(self._attachments))
        self._validate()

    def _load_encrypted_file(self, path: str, mode=None, content: Optional[bytes] = None):
        self._attachments.clear()
        self._refresh_attachments()
        if not self._using_item:
            self._set_items([])
        self._loaded_content = content
        self._loaded_file = os.path.abspath(path) if content is None else path
        self.loaded_chip.set_file(self._loaded_file, None if content is None else len(content))
        self.input_edit.clear()
        self.input_edit.setEnabled(False)
        self.attach_frame.setEnabled(False)
        if mode in (fss3.MODE_PASSWORD, fss3.MODE_KEYS):
            index = self.method_combo.findData('aes' if mode == fss3.MODE_PASSWORD else 'rsa')
            if index >= 0:
                self.method_combo.setCurrentIndex(index)
        self.clear_transient_error()
        self._validate()

    def _unload_file(self):
        self._loaded_file = None
        self._loaded_content = None
        self.loaded_chip.hide()
        if not self._using_item:
            self._set_items([])
        self.input_edit.setEnabled(True)
        self.attach_frame.setEnabled(True)
        self._validate()

    def _on_message_encrypted(self, result: dict):
        self._last_data = None
        self._last_suggested_name = None
        self.result_edit.setPlainText(result['display'])
        self.result_label.setText('Encrypted file to attach to your email')
        self.copy_result.setVisible(False)
        details = []
        if result.get('fingerprint'):
            details.append('Key SHA-256 fingerprint: ' + display_fingerprint(result['fingerprint']))
        details.append(f'The encrypted file ({format_size(result.get("size", 0))}) is saved in the encrypted folder. Attach it to '
                       'your email. If a service accepts only text, use “Export Base64 copy” to '
                       'create a text version.')
        self.status.show_success('Text and file encrypted' if self._running_input.strip()
                                 else 'File encrypted', result['saved_path'],
                                 '\n'.join(details))
        self.status.save_as_button.setVisible(False)
        self.status.path_row_widget.setVisible(True)

    def _show_received(self, attachments: list):
        self._received = list(attachments)
        if not self._received:
            return
        self.received_label.setText(
            'Attached file' if len(self._received) == 1 else
            f'Attached files ({len(self._received)})')
        for index, (name, data) in enumerate(self._received):
            row = QFrame()
            row.setObjectName('fileChip')
            layout = QHBoxLayout(row)
            layout.setContentsMargins(14, 8, 10, 8)
            badge = QLabel('⚠' if is_risky_file(name) else 'FILE')
            badge.setObjectName('fileTypeBadge')
            label = QLabel(name)
            label.setTextFormat(Qt.TextFormat.PlainText)  # name chosen by the sender
            label.setObjectName('fileChipName')
            label.setWordWrap(True)
            label.setMinimumWidth(1)
            label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
            size = QLabel(format_size(len(data)))
            size.setObjectName('fileChipSize')
            save = QPushButton('Save…')
            save.clicked.connect(lambda _=False, i=index: self._save_received(i))
            layout.addWidget(badge)
            layout.addWidget(label, 1)
            layout.addWidget(size)
            layout.addWidget(save)
            self.received_list.addWidget(row)
        self.received_frame.setVisible(True)

    def _clear_received(self):
        self._received = []
        while self.received_list.count():
            item = self.received_list.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        self.received_frame.setVisible(False)

    def _show_saved_path(self, show: bool):
        for widget in (self.status.path_edit, self.status.copy_button,
                       self.status.open_folder_button):
            widget.setVisible(show)

    def _save_all(self):
        """Save the decrypted text and every decrypted file, unencrypted, in one folder."""
        if self._running_mode != 'decrypt':
            return
        has_text = bool(self._last_data)
        files = list(self._received)
        if not has_text and not files:
            return
        count = int(has_text) + len(files)
        message = (f'{count} item' + ('s' if count > 1 else '') + ' will be saved without encryption in '
                                                                  'the folder you choose. Other programs '
                                                                  'and backups may be able to read the '
                                                                  'content.\n\n'
                                                                  'File Secure Suite does not scan files '
                                                                  'for viruses.')
        risky = [name for name, _ in files if is_risky_file(name)]
        title = 'Save all files?'
        if risky:
            title = 'Potentially dangerous files'
            message = ('⚠ These files may contain programs, scripts, macros or hidden files: ' + ', '.join(risky) + '. Open them only if you expected them and '
                                                      'trust the sender.\n\n' + message)
        answer = QMessageBox.question(self, title, message,
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                      QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        start = result_directory(encrypted=False)
        folder = QFileDialog.getExistingDirectory(self, 'Choose a folder for the unencrypted files',
                                                  start)
        if not folder:
            return
        method = METHOD_LABELS.get(self._running_method, '').upper()
        saved = []
        try:
            if has_text:
                path = unique_path_in(folder, self._last_suggested_name or 'decrypted_text.txt')
                _write_atomic(path, self._last_data)
                saved.append(path)
            for name, data in files:
                path = unique_path_in(folder, name)
                _write_atomic(path, data)
                saved.append(path)
        except Exception as e:
            self.status.show_error(f'Could not save: {e}')
            log_operation('SAVE_ALL', folder, method, 'FAILED', error='Output write failed',
                          additional='save_all (gui)')
            return
        log_operation('SAVE_ALL', folder, method, 'SUCCESS',
                      additional=f'save_all (gui), {len(saved)} item(s)')
        self.status.path_edit.setText(saved[0])
        self._show_saved_path(True)
        self.status.detail_label.setText(
            f'Saved without encryption in {folder}: ' + ', '.join(os.path.basename(p) for p in saved))
        self.status.detail_label.setVisible(True)
        _flash_button_text(self.status.save_as_button, 'Saved')

    def _save_received(self, index: int):
        if not 0 <= index < len(self._received):
            return
        name, data = self._received[index]
        message = (f'“{name}” will be saved without encryption in the folder you choose. Other '
                   'programs and backups may be able to read it.\n\n'
                   'File Secure Suite does not scan files for viruses.')
        title = 'Save attached file?'
        if is_risky_file(name):
            extension = os.path.splitext(name)[1] or 'no extension'
            title = 'Potentially dangerous file'
            message = (f'⚠ This type of file ({extension}) may contain programs, scripts, macros or '
                       'hidden files. Open it only if you expected it and trust the sender. If '
                       'you are not sure, scan it with an antivirus program first.\n\n'
                       + message)
        answer = QMessageBox.question(self, title, message,
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                      QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            default_path = suggest_output_path(name)
        except ValueError:
            default_path = os.path.join(DECRYPTED_DIR, name)
        path, _ = QFileDialog.getSaveFileName(self, 'Save attached file (unencrypted)',
                                              default_path, 'All files (*)')
        if not path:
            return
        method = METHOD_LABELS.get(self._running_method, '').upper()
        try:
            _write_atomic(path, data)
        except Exception as e:
            self.status.show_error(f'Could not save: {e}')
            log_operation('SAVE_ATTACHMENT', path, method, 'FAILED',
                          error='Output write failed', additional='save_attachment (gui)')
            return
        log_operation('SAVE_ATTACHMENT', path, method, 'SUCCESS', additional='save_attachment (gui)')
        self.status.path_edit.setText(path)
        self._show_saved_path(True)
        self.status.path_row_widget.setVisible(True)
        self.status.detail_label.setText(f'Attached file saved without encryption: {os.path.basename(path)}')
        self.status.detail_label.setVisible(True)

    def clear_transient_error(self):
        """Clear an old error while preserving successful operation results."""
        if self.status.property('state') == 'error':
            self.status.clear()

    def _clear_input(self):
        if self.role == 'encrypt' and self._attachments:
            self._attachments.clear()
            self._refresh_attachments()
        self.input_edit.clear()
        self.clear_transient_error()

    def _copy_result(self):
        text = self.result_edit.toPlainText()
        if not text:
            return
        if self._running_mode == 'decrypt':
            QGuiApplication.clipboard().setText(text)
            self._sensitive_clipboard_value = text
            self._clipboard_timer.start(CLIPBOARD_CLEAR_TIMEOUT * 1000)
            _flash_button_text(
                self.copy_result, f'Copied (clears in {CLIPBOARD_CLEAR_TIMEOUT}s)')
        else:
            QGuiApplication.clipboard().setText(text)
            _flash_button_text(self.copy_result, 'Copied')

    def _clear_sensitive_clipboard(self):
        expected = self._sensitive_clipboard_value
        if expected is None:
            return
        clipboard = QGuiApplication.clipboard()
        if clipboard.text() == expected:
            clipboard.clear()
        self._sensitive_clipboard_value = None

    def _clear_result(self):
        if hasattr(self, 'save_text_button'):
            self.save_text_button.setVisible(False)
        if hasattr(self, 'b64_button'):
            self.b64_button.setVisible(False)
            self._show_result_box(False)
        self.result_edit.clear()
        self.result_label.setText('Result')
        self.copy_result.setText('Copy result')
        self.copy_result.setVisible(True)
        self._last_data = None
        self._last_suggested_name = None
        self._clear_received()

    def _end_session(self):
        self._show_result_box(False)
        self._last_data = None
        self._last_suggested_name = None
        self._clear_received()
        self._attachments.clear()
        self._refresh_attachments()
        self._unload_file()
        self.copy_result.setVisible(True)
        self.input_edit.clear()
        self.result_edit.clear()
        self.result_label.setText('Result')
        self.copy_result.setText('Copy result')
        self.chat_password.clear()
        self.public_key.clear()
        self.private_key.clear()
        self.private_password.clear()
        self.status.clear()

    def _paste_input(self):
        text = QGuiApplication.clipboard().text()
        if not text:
            self.status.show_error('The clipboard does not contain text.')
            return
        self.input_edit.setPlainText(text)
        self.clear_transient_error()

    def _load_dropped_files(self, paths: list):
        if self.role == 'encrypt':
            self._add_attachments(paths)      # Encrypt: a dropped file is the file to encrypt
            return
        if len(paths) != 1:
            self.status.show_error('Decrypt opens one item at a time. To decrypt several files '
                                   'together, use Multi Files.')
            return
        self._load_path(paths[0])

    def _load_from_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, 'Open encrypted text or email',
            ENCRYPTED_DIR if os.path.isdir(ENCRYPTED_DIR) else APP_DIR,
            'Encrypted file, text or email (*.fss3 *.b64 *.txt *.asc *.eml *.msg);;All files (*)')
        if path:
            self._load_path(path)

    def _load_email(self, path: str):
        """Load what is encrypted in an e-mail: the first item, or another one on request."""
        try:
            items = find_encrypted_in_email(path)
        except CryptoError as e:
            self.status.show_error(str(e))
            return
        self._use_item(items, 0)

    @staticmethod
    def _item_name(items: list, index: int) -> str:
        item = items[index]
        mode = {fss3.MODE_PASSWORD: 'Password', fss3.MODE_KEYS: 'Keys'}.get(item['mode'], 'old FSS format')
        if item['kind'] == 'file':
            return f'{item["name"]}, {format_size(len(item["data"]))} ({mode})'
        number = sum(1 for other in items[:index + 1] if other['kind'] == 'text')
        return f'Encrypted text {number} ({mode})'

    def _set_items(self, items: list, index: int = 0):
        self._found_items = items
        self._found_index = index
        if len(items) > 1:
            which = 'The first one' if index == 0 else f'Number {index + 1}'
            self.found_label.setText(f'{len(items)} encrypted items were found. {which} is selected: '
                                     f'{self._item_name(items, index)}.')
        self.found_row.setVisible(len(items) > 1)

    def _use_item(self, items: list, index: int):
        """Load one of the encrypted items, keeping the list for “Choose another…”."""
        item = items[index]
        self._using_item = True
        try:
            if item['kind'] == 'file':
                self._load_encrypted_file(item['name'], item['mode'], content=item['data'])
            else:
                if self._loaded_file is not None:
                    self._unload_file()
                self.input_edit.setPlainText(fss3.container_to_armor(item['data']))
                self.clear_transient_error()
        finally:
            self._using_item = False
        self._set_items(items, index)

    def _choose_item(self):
        items = self._found_items
        labels = [f'{number}. {self._item_name(items, number - 1)}' for number in range(1, len(items) + 1)]
        choice, ok = QInputDialog.getItem(self, 'Choose what to open', 'Encrypted items', labels,
                                          self._found_index, False)
        if ok and choice in labels:
            self._clear_result()
            self._use_item(items, labels.index(choice))

    def open_file(self, path: str):
        """Load a file opened from the system, in place of the one loaded before."""
        if self._loaded_file is not None:
            self._unload_file()
        self._load_path(path)

    def _load_path(self, path: str):
        if path.lower().endswith(EMAIL_EXTS):
            self._load_email(path)
            return
        try:
            kind, value = classify_encrypted_path(path)
        except CryptoError as e:
            self.status.show_error(str(e))
            return
        if kind == 'file':
            self._load_encrypted_file(path, value)
            return
        data = value
        self.input_edit.setPlainText(data)
        self.clear_transient_error()

    def _save_as(self):
        """Save the decrypted text, and nothing else, as plain UTF-8."""
        if self._last_data is None or self._running_mode != 'decrypt':
            return
        default_name = self._last_suggested_name or os.path.basename(self.status.path_edit.text())
        default_path = os.path.join(result_directory(encrypted=False), default_name)
        path, _ = QFileDialog.getSaveFileName(self, 'Save decrypted text (unencrypted)',
                                              default_path, 'Text files (*.txt);;All files (*)')
        if not path:
            return
        method = METHOD_LABELS.get(self._running_method, '').upper()
        try:
            _write_atomic(path, self._last_data)
        except Exception as e:
            self.status.show_error(f'Could not save: {e}')
            log_operation('SAVE_TEXT', path, method, 'FAILED',
                          error='Output write failed', additional='save_decrypted_text (gui)')
            return
        self.status.path_edit.setText(path)
        self._show_saved_path(True)
        self.status.path_row_widget.setVisible(True)
        self.status.detail_label.setText('The decrypted text was saved without encryption.')
        self.status.detail_label.setVisible(True)
        log_operation('SAVE_TEXT', path, method, 'SUCCESS', additional='save_decrypted_text (gui)')
        _flash_button_text(self.save_text_button, 'Saved')


class KeyResultCard(QFrame):
    """Show a generated key pair, its public-key QR, and saved paths."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('resultCard')
        self.setVisible(False)
        self._qr_data: Optional[bytes] = None
        self._qr_path = ''
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)

        title_row = QHBoxLayout()
        self.title_label = QLabel('')
        self.title_label.setObjectName('statusTitle')
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        title_row.addWidget(self.title_label)
        title_row.addStretch(1)
        self.open_folder_button = QPushButton('Open folder')
        self.open_folder_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_folder_button.clicked.connect(self._open_keys_folder)
        title_row.addWidget(self.open_folder_button)
        self.clear_button = QPushButton('Clear')
        self.clear_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_button.clicked.connect(self.clear)
        title_row.addWidget(self.clear_button)
        layout.addLayout(title_row)

        clear_note = QLabel(
            'Clear hides only this result. The key files on disk are not deleted.')
        clear_note.setObjectName('fieldNote')
        clear_note.setWordWrap(True)
        layout.addWidget(clear_note)

        self.fingerprint_label = QLabel('')
        self.fingerprint_label.setObjectName('fingerprint')
        self.fingerprint_label.setWordWrap(True)
        layout.addWidget(self.fingerprint_label)

        self.private_row = self._path_row('Private key')
        self.public_row = self._path_row('Public key')
        self.info_row = self._path_row('Key information')
        self.qr_row = self._path_row('Public key QR')
        layout.addWidget(self.private_row['widget'])
        layout.addWidget(self.public_row['widget'])
        layout.addWidget(self.info_row['widget'])
        layout.addWidget(self.qr_row['widget'])

        qr_heading = QLabel('Public key QR code')
        qr_heading.setObjectName('fieldLabel')
        layout.addWidget(qr_heading)
        self.qr_label = QLabel('')
        self.qr_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.qr_label.setMinimumHeight(280)
        layout.addWidget(self.qr_label)

        qr_actions = QHBoxLayout()
        qr_actions.addStretch(1)
        self.save_qr_button = QPushButton('Save QR image as…')
        self.save_qr_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.save_qr_button.clicked.connect(self._save_qr_as)
        qr_actions.addWidget(self.save_qr_button)
        qr_actions.addStretch(1)
        layout.addLayout(qr_actions)
        self.qr_feedback = QLabel('The QR code contains only the public key.')
        self.qr_feedback.setObjectName('fieldNote')
        self.qr_feedback.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.qr_feedback.setWordWrap(True)
        layout.addWidget(self.qr_feedback)

        warn = QLabel('Keep the private key in a safe place. Anyone who has the key and its '
                      'password can decrypt everything encrypted for it.')
        warn.setObjectName('fieldNote')
        warn.setWordWrap(True)
        layout.addWidget(warn)

    def _path_row(self, label_text: str) -> dict:
        row = QWidget()
        h = QHBoxLayout(row)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(6)
        label = QLabel(label_text)
        label.setObjectName('fieldLabel')
        label.setFixedWidth(120)
        edit = QLineEdit()
        edit.setReadOnly(True)
        h.addWidget(label)
        h.addWidget(edit, 1)
        return {'widget': row, 'edit': edit}

    def _open_keys_folder(self):
        path = self.private_row['edit'].text()
        if path:
            open_folder(os.path.dirname(path))

    def _save_qr_as(self):
        if not self._qr_data:
            return
        default_name = os.path.basename(self._qr_path) or 'public_key_qr.png'
        path, _ = QFileDialog.getSaveFileName(
            self, 'Save public key QR image', default_name, 'PNG image (*.png)')
        if not path:
            return
        if not path.lower().endswith('.png'):
            path += '.png'
        try:
            _write_atomic(path, self._qr_data)
        except Exception as e:
            self.qr_feedback.setProperty('state', 'error')
            self.qr_feedback.setText(f'Could not save the QR image: {e}')
        else:
            self.qr_feedback.setProperty('state', 'ok')
            self.qr_feedback.setText(f'QR image saved: {path}')
            _flash_button_text(self.save_qr_button, 'Saved')
        self.qr_feedback.style().unpolish(self.qr_feedback)
        self.qr_feedback.style().polish(self.qr_feedback)

    def show_result(self, result: dict):
        self.title_label.setText(f"Key “{result['keyname']}” generated")
        self.fingerprint_label.setProperty('state', 'ok')
        self.fingerprint_label.setText(
            f"SHA-256 fingerprint: {display_fingerprint(result['fingerprint'])}")
        self.fingerprint_label.style().unpolish(self.fingerprint_label)
        self.fingerprint_label.style().polish(self.fingerprint_label)
        self.private_row['edit'].setText(result['private_file'])
        self.public_row['edit'].setText(result['public_file'])
        self.info_row['edit'].setText(result.get('info_file') or '')
        self.info_row['widget'].setVisible(bool(result.get('info_file')))
        self.qr_row['edit'].setText(result['qr_file'])
        self._qr_data = result['qr_data']
        self._qr_path = result['qr_file']
        pixmap = QPixmap()
        pixmap.loadFromData(self._qr_data, 'PNG')
        self.qr_label.setPixmap(pixmap.scaled(
            280, 280, Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.FastTransformation))
        self.qr_feedback.setProperty('state', 'ok')
        self.qr_feedback.setText(('The QR code was saved automatically. It contains only the '
                                  'public key.'))
        self.qr_feedback.style().unpolish(self.qr_feedback)
        self.qr_feedback.style().polish(self.qr_feedback)
        self.save_qr_button.setText('Save QR image as…')
        self.setVisible(True)

    def clear(self):
        """Reset this view only. Does not touch the key files already saved to disk."""
        self.title_label.clear()
        self.fingerprint_label.clear()
        self.fingerprint_label.setProperty('state', '')
        self.fingerprint_label.style().unpolish(self.fingerprint_label)
        self.fingerprint_label.style().polish(self.fingerprint_label)
        for row in (self.private_row, self.public_row, self.info_row, self.qr_row):
            row['edit'].clear()
        self.qr_label.clear()
        self._qr_data = None
        self._qr_path = ''
        self.qr_feedback.setProperty('state', '')
        self.qr_feedback.setText('The QR code contains only the public key.')
        self.qr_feedback.style().unpolish(self.qr_feedback)
        self.qr_feedback.style().polish(self.qr_feedback)
        self.save_qr_button.setText('Save QR image as…')
        self.setVisible(False)


class GenerateKeyCard(QFrame):
    """The generation form: name, password (always), generate. Runs off the
    GUI thread because protecting the private key (Argon2id) takes a moment."""

    generated = Signal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('card')
        self._thread: Optional[QThread] = None
        self._worker: Optional[Worker] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        title = QLabel('Generate a new key pair')
        title.setObjectName('cardTitle')
        layout.addWidget(title)

        name_label = QLabel('Key name')
        name_label.setObjectName('fieldLabel')
        layout.addWidget(name_label)
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText('For example, “work” or “personal”')
        layout.addWidget(self.name_edit)

        pw_label = QLabel('Private key password')
        pw_label.setObjectName('fieldLabel')
        layout.addWidget(pw_label)
        protect_note = QLabel(
            'A private key must have a password. A generated passphrase is recommended because '
            'it is strong and easy to remember.')
        protect_note.setObjectName('fieldNote')
        protect_note.setWordWrap(True)
        layout.addWidget(protect_note)
        self.password_chooser = PasswordChooser('Private key password', confirm=True)
        layout.addWidget(self.password_chooser)

        self.generate_button = QPushButton('Generate key pair')
        self.generate_button.setObjectName('primaryButton')
        self.generate_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.generate_button.setEnabled(False)
        self.generate_button.clicked.connect(self._run)
        layout.addWidget(self.generate_button)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        self.hint_label = QLabel('')
        self.hint_label.setObjectName('fieldNote')
        self.hint_label.setVisible(False)
        self.hint_label.setWordWrap(True)
        layout.addWidget(self.hint_label)

        self.result = KeyResultCard()
        layout.addWidget(self.result)

        self.name_edit.textChanged.connect(self._validate)
        self.password_chooser.changed.connect(self._validate)
        self._validate()

    def _validate(self):
        ok = bool(self.name_edit.text().strip()) and self.password_chooser.refresh()
        self.generate_button.setEnabled(ok and self._thread is None)

    def _run(self):
        keyname = self.name_edit.text().strip()
        password = self.password_chooser.text()
        password_kind = self.password_chooser.kind()
        if not self.password_chooser.confirm_weak(self):
            return

        self.result.setVisible(False)
        self.progress.setVisible(True)
        self.hint_label.setProperty('state', '')
        self.hint_label.style().unpolish(self.hint_label)
        self.hint_label.style().polish(self.hint_label)
        self.hint_label.setText('Generating the key pair…')
        self.hint_label.setVisible(True)
        self.generate_button.setEnabled(False)

        self._thread = QThread(self)
        self._worker = Worker(generate_keypair, dict(keyname=keyname, password=password,
                                                     password_kind=password_kind))
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.succeeded.connect(self._on_success)
        self._worker.failed.connect(self._on_failure)
        self._worker.succeeded.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._cleanup)
        self._thread.start()

    def _cleanup(self):
        self._thread = None
        self._worker = None
        self.progress.setVisible(False)
        self._validate()

    def _on_success(self, result: dict):
        self.hint_label.setVisible(False)
        self.result.show_result(result)
        self.name_edit.clear()
        self.password_chooser.clear()
        self.generated.emit(result)

    def _on_failure(self, message: str):
        self.hint_label.setProperty('state', 'error')
        self.hint_label.setText(message)
        self.hint_label.setVisible(True)
        self.hint_label.style().unpolish(self.hint_label)
        self.hint_label.style().polish(self.hint_label)


class KeysPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(16)

        heading = QLabel('Key Generation')
        heading.setObjectName('panelHeading')
        subheading = QLabel('<b>Generate a new key pair that combines X25519 with ML-KEM-1024, '
                            'the NIST post-quantum standard.</b>')
        subheading.setObjectName('panelSubheading')
        subheading.setWordWrap(True)
        heading_row = QHBoxLayout()
        heading_row.addWidget(heading)
        heading_row.addStretch(1)
        root.addLayout(heading_row)
        root.addWidget(subheading)

        self.credentials_warning = QLabel(
            '⚠ If you lose the password or the private key, the data cannot be recovered. There '
            'is no backdoor and no master key.')
        self.credentials_warning.setObjectName('fieldNote')
        self.credentials_warning.setProperty('state', 'weak')
        self.credentials_warning.setWordWrap(True)
        root.addWidget(self.credentials_warning)
        self.credentials_warning.style().unpolish(self.credentials_warning)
        self.credentials_warning.style().polish(self.credentials_warning)

        self.key_storage_warning = QLabel(
            '⚠ Keep the private key file and its password in separate and secure places. Anyone '
            'who has both can decrypt everything protected by this key.')
        self.key_storage_warning.setObjectName('fieldNote')
        self.key_storage_warning.setProperty('state', 'weak')
        self.key_storage_warning.setWordWrap(True)
        root.addWidget(self.key_storage_warning)
        self.key_storage_warning.style().unpolish(self.key_storage_warning)
        self.key_storage_warning.style().polish(self.key_storage_warning)

        self.result_note = collapsible_note(
            'A key pair has two parts.\n'
            '• The public key (.fss3pub) is for sharing. Other people use it to encrypt content '
            'for you.\n'
            '• The private key (.fss3key) is for you only. It decrypts the content encrypted '
            'with your public key and is protected by a password.\n\n'
            'Send your public key to the people you communicate with and ask for theirs. Save '
            'the keys you receive in Contacts.\n\n'
            'The program saves your key pair in the keys folder, together with a QR image of the '
            'public key and an information file. When you leave this page the result disappears '
            'from the screen, but the files stay in the keys folder.\n\n'
            'Old FSS2 keys (RSA) cannot encrypt new content. They are used only to open old '
            'files.')
        root.addWidget(self.result_note)

        self.generate_card = GenerateKeyCard()
        root.addWidget(self.generate_card)
        root.addStretch(1)


class ContactsPanel(QWidget):
    """Public keys received from other people. 'Clear' does not exist on this page:
    contacts are only removed (and can be restored) or, from there, deleted."""

    contacts_changed = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(16)
        heading = QLabel('Contacts')
        heading.setObjectName('panelHeading')
        root.addWidget(heading)
        subtitle = QLabel('<b>Save the public keys you receive from other people. Your own keys '
                          'are in Key Management.</b>')
        subtitle.setObjectName('panelSubheading')
        subtitle.setWordWrap(True)
        root.addWidget(subtitle)
        root.addWidget(collapsible_note(
            'Add the public key a person sent you. The program suggests a name taken from the '
            'file name, and you can change it. You can then choose that person as the recipient '
            'in Encrypt and Multi Files.\n\n'
            'Before you use a new key, compare its whole fingerprint with its owner in person or '
            'by voice. This confirms that the key was not replaced during delivery. The key '
            'reference is only the first 12 characters of the fingerprint. It helps you '
            'recognise a key but is not enough to verify it.\n\n'
            '“Back up contacts” copies all saved contacts to a dated folder inside backup. '
            '“Restore from backup…” adds the missing ones and never changes the contacts already '
            'saved.\n\n'
            'Contact names are visible to anyone who can open the program folder. Use initials '
            'or a nickname if you prefer not to show who you write to.'))

        add_card = QFrame()
        add_card.setObjectName('card')
        add_layout = QVBoxLayout(add_card)
        add_title = QLabel('Add a contact')
        add_title.setObjectName('cardTitle')
        add_layout.addWidget(add_title)
        self.picker = KeyPicker('Load public key…', 'Choose the public key you received',
                                mode='public', start_dir=os.path.expanduser('~'))
        self.picker.clear_button.setVisible(False)
        self.picker.changed.connect(self._on_key_changed)
        add_layout.addWidget(self.picker)
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText('Name of the contact')
        self.name_edit.setMaxLength(MAX_CONTACT_NAME)
        self.name_edit.textChanged.connect(self._validate)
        self.name_edit.returnPressed.connect(self._add)
        add_layout.addWidget(self.name_edit)
        self._suggested_name = ''
        self.name_note = QLabel('Suggested from the file name. Check the fingerprint to confirm '
                                'the owner.')
        self.name_note.setObjectName('fieldNote')
        self.name_note.setWordWrap(True)
        self.name_note.setVisible(False)
        add_layout.addWidget(self.name_note)
        self.add_button = QPushButton('Add contact')
        self.add_button.setObjectName('primaryButton')
        self.add_button.setEnabled(False)
        self.add_button.clicked.connect(self._add)
        add_layout.addWidget(self.add_button)
        root.addWidget(add_card)

        self.message = QLabel('')
        self.message.setObjectName('fieldNote')
        self.message.setWordWrap(True)
        self.message.setVisible(False)
        root.addWidget(self.message)

        self.list_title = QLabel('Saved contacts')
        self.list_title.setObjectName('cardTitle')
        root.addWidget(self.list_title)
        self.list_layout = QVBoxLayout()
        self.list_layout.setSpacing(8)
        root.addLayout(self.list_layout)

        backup_row = QHBoxLayout()
        self.backup_button = QPushButton('Back up contacts')
        self.backup_button.clicked.connect(self._backup)
        backup_row.addWidget(self.backup_button)
        restore_button = QPushButton('Restore from backup…')
        restore_button.clicked.connect(self._restore_backup)
        backup_row.addWidget(restore_button)
        backup_row.addStretch(1)
        root.addLayout(backup_row)
        # A backup is confirmed on the page, and its outcome is shown in the same place.
        self.backup_card = QFrame()
        self.backup_card.setObjectName('card')
        card_layout = QVBoxLayout(self.backup_card)
        self.backup_title = QLabel('')
        self.backup_title.setObjectName('cardTitle')
        card_layout.addWidget(self.backup_title)
        self.backup_names = QLabel('')
        self.backup_names.setTextFormat(Qt.TextFormat.PlainText)
        self.backup_names.setWordWrap(True)
        card_layout.addWidget(self.backup_names)
        self.backup_skipped = QLabel('')
        self.backup_skipped.setTextFormat(Qt.TextFormat.PlainText)
        self.backup_skipped.setObjectName('fieldNote')
        self.backup_skipped.setProperty('state', 'error')
        self.backup_skipped.setWordWrap(True)
        card_layout.addWidget(self.backup_skipped)
        card_note = QLabel('A new folder with today’s date will be created inside backup.')
        card_note.setObjectName('fieldNote')
        card_note.setWordWrap(True)
        card_layout.addWidget(card_note)
        card_buttons = QHBoxLayout()
        self.backup_now_button = QPushButton('Back up now')
        self.backup_now_button.clicked.connect(self._backup_now)
        card_buttons.addWidget(self.backup_now_button)
        cancel_button = QPushButton('Cancel')
        cancel_button.clicked.connect(lambda: self.backup_card.setVisible(False))
        card_buttons.addWidget(cancel_button)
        card_buttons.addStretch(1)
        card_layout.addLayout(card_buttons)
        self.backup_card.setVisible(False)
        root.addWidget(self.backup_card)

        self.backup_result = QWidget()
        self.backup_result.setObjectName('transparentRow')
        result_layout = QHBoxLayout(self.backup_result)
        result_layout.setContentsMargins(0, 0, 0, 0)
        self.backup_message = QLabel('')
        self.backup_message.setTextFormat(Qt.TextFormat.PlainText)
        self.backup_message.setObjectName('fieldNote')
        self.backup_message.setWordWrap(True)
        result_layout.addWidget(self.backup_message, 1)
        self.open_backup_button = QPushButton('Open folder')
        self.open_backup_button.clicked.connect(self._open_backup)
        result_layout.addWidget(self.open_backup_button)
        self._backup_folder = ''
        self.backup_result.setVisible(False)
        root.addWidget(self.backup_result)

        self.removed_toggle = QToolButton()
        self.removed_toggle.setObjectName('linkButton')
        self.removed_toggle.setCheckable(True)
        self.removed_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.removed_toggle.toggled.connect(self._show_removed)
        root.addWidget(self.removed_toggle, 0, Qt.AlignmentFlag.AlignLeft)
        self.removed_box = QWidget()
        self.removed_box.setObjectName('transparentRow')
        removed_layout = QVBoxLayout(self.removed_box)
        removed_layout.setContentsMargins(0, 0, 0, 0)
        removed_layout.setSpacing(8)
        removed_note = QLabel('Restore a contact to use it again, or delete it permanently.')
        removed_note.setObjectName('fieldNote')
        removed_note.setWordWrap(True)
        removed_layout.addWidget(removed_note)
        self.removed_list = QVBoxLayout()
        self.removed_list.setSpacing(8)
        removed_layout.addLayout(self.removed_list)
        root.addWidget(self.removed_box)

        root.addSpacing(24)
        remove_all_row = QHBoxLayout()
        remove_all_row.addStretch(1)
        self.remove_all_button = QPushButton('Remove all contacts…')
        self.remove_all_button.clicked.connect(self._remove_all)
        remove_all_row.addWidget(self.remove_all_button)
        root.addLayout(remove_all_row)
        root.addStretch(1)
        self.removed_box.setVisible(False)
        self.refresh()

    # ---- list ----
    @staticmethod
    def _empty(layout):
        while layout.count():
            widget = layout.takeAt(0).widget()
            if widget is not None:
                widget.hide()
                widget.deleteLater()

    def refresh(self):
        contacts, removed = list_contacts(), list_contacts(removed=True)
        self._empty(self.list_layout)
        self._empty(self.removed_list)
        self.list_title.setText(f'Saved contacts ({len(contacts)})')
        if not contacts:
            note = QLabel('No contacts saved yet.')
            note.setObjectName('fieldNote')
            self.list_layout.addWidget(note)
        for contact in contacts:
            self.list_layout.addWidget(self._row(contact, removed=False))
        for contact in removed:
            self.removed_list.addWidget(self._row(contact, removed=True))
        self._removed_count = len(removed)
        self.removed_toggle.setVisible(bool(removed))
        if not removed:
            self.removed_toggle.setChecked(False)
        self._show_removed(self.removed_toggle.isChecked())
        self.remove_all_button.setVisible(bool(contacts))
        self.backup_button.setEnabled(any(not c['problem'] for c in contacts))
        self.backup_card.setVisible(False)         # its list of names could be out of date

    def _show_removed(self, on: bool):
        self.removed_toggle.setText(f"Removed contacts ({self._removed_count}) {'▾' if on else '▸'}")
        self.removed_box.setVisible(on and self._removed_count > 0)

    def _row(self, contact: dict, removed: bool) -> QFrame:
        card = QFrame()
        card.setObjectName('card')
        layout = QVBoxLayout(card)
        layout.setSpacing(4)
        top = QHBoxLayout()
        name = QLabel(contact['name'])
        name.setTextFormat(Qt.TextFormat.PlainText)
        name.setObjectName('fileChipName')
        name.setWordWrap(True)
        top.addWidget(name, 1)
        if removed:
            actions = (('Restore', self._restore), ('Delete permanently', self._delete))
        else:
            actions = (('Rename', self._rename), ('Remove', self._remove))
        for text, action in actions:
            if contact['problem'] and text in ('Restore', 'Rename'):
                continue
            button = QPushButton(text)
            button.clicked.connect(lambda _=False, a=action, c=contact: a(c))
            top.addWidget(button)
        layout.addLayout(top)
        if contact['problem']:
            problem = QLabel(contact['problem'])
            problem.setObjectName('fieldNote')
            problem.setProperty('state', 'error')
            problem.setWordWrap(True)
            layout.addWidget(problem)
        else:
            reference = QLabel(f'Key reference: {key_reference(contact["fingerprint"])}\n'
                               f'Saved on: {contact["added"]}')
            reference.setObjectName('fieldNote')
            layout.addWidget(reference)
            if is_own_public_key(contact['fingerprint']):
                own = QLabel('This is your own key.')
                own.setObjectName('fieldNote')
                own.setProperty('state', 'weak')
                layout.addWidget(own)
            layout.addWidget(collapsible_note(
                display_fingerprint(contact['fingerprint']),
                title='SHA-256 fingerprint'))
        return card

    # ---- actions ----
    def _say(self, text: str, ok: bool, backup: bool = False, folder: str = ''):
        """Show an outcome above the list or, for backups, under the backup buttons."""
        self.backup_card.setVisible(False)
        self._backup_folder = folder
        self.open_backup_button.setVisible(bool(folder))
        shown = self.backup_message if backup else self.message
        shown.setProperty('state', 'ok' if ok else 'error')
        shown.setText(text)
        shown.style().unpolish(shown)
        shown.style().polish(shown)
        self.message.setVisible(bool(text) and not backup)
        self.backup_result.setVisible(bool(text) and backup)

    def _on_key_changed(self):
        """Suggest a name for the loaded key. A name typed by the user is never replaced."""
        current = self.name_edit.text().strip()
        if not current or current == self._suggested_name:
            self._suggested_name = (suggest_contact_name(self.picker.path_edit.text())
                                    if self.picker.has_key() else '')
            self.name_edit.setText(self._suggested_name)
        self._validate()

    def open_file(self, path: str):
        """Load a public key opened from the system. It is saved only with “Add contact”."""
        self._say('', True)
        self.name_edit.clear()          # a name typed for another key must not stay
        self.picker.load(path)
        known = contact_with_key(self.picker.public_key.fingerprint()) if self.picker.has_key() else None
        if known:
            self._say(f'This key is already in your contacts as {known["name"]}.', True)

    def _validate(self, *_):
        name = self.name_edit.text().strip()
        self.add_button.setEnabled(self.picker.has_key() and bool(name))
        self.name_note.setVisible(bool(name) and name == self._suggested_name)

    def _confirm(self, title: str, text: str) -> bool:
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle(title)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(text)
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        return box.exec() == QMessageBox.StandardButton.Yes

    def _do(self, action, done: str) -> bool:
        try:
            action()
        except Exception as e:
            self._say(str(e), False)
            self.refresh()
            return False
        self._say(done, True)
        self.refresh()
        self.contacts_changed.emit()
        return True

    def _add(self):
        if not self.add_button.isEnabled():
            return
        key = self.picker.public_key
        try:
            name = clean_contact_name(self.name_edit.text())
        except CryptoError as e:
            self._say(str(e), False)
            return
        if (is_own_public_key(key.fingerprint()) and contact_with_key(key.fingerprint()) is None
                and not self._confirm(
                    'This is your own key',
                    'This public key belongs to one of your own key pairs.\n\n'
                    'Only you will be able to open what you encrypt with it.\n\n'
                    'Add it to your contacts anyway?')):
            return
        others = [c for c in contacts_named(name) if c['fingerprint'] != key.fingerprint()]
        if others and not self._confirm(
                'Different key for the same name',
                f'You already have a different key saved as {name}.\n\n'
                f'Saved key: {key_reference(others[0]["fingerprint"]) or "not readable"}\n'
                f'New key: {key_reference(key.fingerprint())}\n\n'
                'Check the new fingerprint with this person before you use it. '
                'The saved key will not be replaced.\n\nSave the new key as well?'):
            return
        done = (f'{name} was added. This is your own key.' if is_own_public_key(key.fingerprint())
                else f'{name} was added. Compare the fingerprint with this person before you use '
                     'the key.')
        if self._do(lambda: add_contact(key, name), done):
            self.picker.clear()
            self.name_edit.clear()

    def _rename(self, contact: dict):
        name, ok = QInputDialog.getText(self, 'Rename contact', 'New name',
                                        QLineEdit.EchoMode.Normal, contact['name'])
        if ok:
            self._do(lambda: rename_contact(contact, name), 'The contact was renamed.')

    def _remove(self, contact: dict):
        reference = key_reference(contact['fingerprint'])
        if self._confirm('Remove contact',
                         f'Remove {contact["name"]}?'
                         + (f'\nKey reference: {reference}' if reference else '')
                         + '\n\nYou can restore this contact later from Removed contacts.'):
            self._do(lambda: remove_contact(contact), f'{contact["name"]} was removed.')

    def _remove_all(self):
        contacts = list_contacts()
        if not contacts:
            return
        text, ok = QInputDialog.getText(
            self, 'Remove all contacts',
            f'This will remove all your contacts ({len(contacts)}).\n'
            'You can restore them later from Removed contacts.\n\nType REMOVE to confirm.')
        if not ok:
            return
        if text.strip() != 'REMOVE':
            self._say('Nothing was removed. The confirmation word did not match.', False)
            return

        def remove_every():
            for contact in contacts:
                remove_contact(contact)
        self._do(remove_every, 'All contacts were removed.')

    def _backup(self):
        """Show what will be copied; the copy starts with “Back up now”."""
        def names(items: list) -> str:
            text = ', '.join(c['name'] for c in items[:10])
            return text + (f' and {len(items) - 10} more' if len(items) > 10 else '')
        contacts = list_contacts()
        valid = [c for c in contacts if not c['problem']]
        skipped = [c for c in contacts if c['problem']]
        self._say('', True)
        if not valid:
            self._say('There are no contacts to back up.', False, backup=True)
            return
        self.backup_title.setText(f'Back up {len(valid)} contact{"s" if len(valid) != 1 else ""}')
        self.backup_names.setText(names(valid))
        self.backup_skipped.setText('Not included because the key is not valid: ' + names(skipped))
        self.backup_skipped.setVisible(bool(skipped))
        self.backup_card.setVisible(True)
        self._scroll_to(self.backup_card)

    def _scroll_to(self, widget: QWidget):
        """Bring a widget that has just appeared into view, once the page has its new size."""
        area = self.parentWidget()
        while area is not None and not isinstance(area, QScrollArea):
            area = area.parentWidget()
        if area is not None:
            QTimer.singleShot(50, self, lambda: area.ensureWidgetVisible(widget, 0, 24))

    def _backup_now(self):
        try:
            result = backup_contacts()
        except Exception as e:
            self._say(str(e), False, backup=True)
            return
        count = result['count']
        self._say(f'Backup completed. {count} contact{"s" if count != 1 else ""} copied.\n'
                  f'{os.path.relpath(result["folder"], APP_DIR)}', True, backup=True,
                  folder=result['folder'])
        self._scroll_to(self.backup_result)

    def _open_backup(self):
        try:
            open_folder(self._backup_folder)
        except Exception as e:
            self._say(str(e), False, backup=True)

    def _restore_backup(self):
        start = BACKUP_DIR if os.path.isdir(BACKUP_DIR) else APP_DIR
        folder = QFileDialog.getExistingDirectory(self, 'Choose the contacts backup folder', start)
        if not folder:
            return
        try:
            result = restore_contacts_backup(folder)
        except Exception as e:
            self._say(str(e), False, backup=True)
            return
        parts = [f'Contacts added: {result["added"]}.']
        if result['known']:
            parts.append(f'Already saved: {result["known"]}.')
        if result['conflicts']:
            parts.append('Not added because a different key is saved with the same name: '
                         + ', '.join(result['conflicts']) + '.')
        if result['invalid']:
            parts.append(f'Files that are not valid contacts: {result["invalid"]}.')
        self._say(' '.join(parts), not (result['conflicts'] or result['invalid']), backup=True)
        self.refresh()
        self.contacts_changed.emit()

    def _restore(self, contact: dict):
        self._do(lambda: restore_contact(contact), f'{contact["name"]} was restored.')

    def _delete(self, contact: dict):
        if self._confirm('Delete permanently',
                         f'Delete {contact["name"]} permanently?\n\nThis cannot be undone. To write '
                         'to this person again you will need to ask for the public key.'):
            self._do(lambda: delete_removed_contact(contact),
                     f'{contact["name"]} was deleted permanently.')

    def reset(self):
        """Leaving the page: messages and the unsaved form go away, contacts stay."""
        self._say('', True)
        self.picker.clear()
        self.name_edit.clear()
        self.removed_toggle.setChecked(False)


class KeyManagementPanel(QWidget):
    """Export a public key, change a private-key password, rename and back up keys."""

    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(16)

        heading = QLabel('Key Management')
        heading.setObjectName('panelHeading')
        root.addWidget(heading)
        subtitle = QLabel('<b>Export a public key, change the password of a private key, '
                          'rename or back up keys.</b>')
        subtitle.setObjectName('panelSubheading')
        subtitle.setWordWrap(True)
        root.addWidget(subtitle)
        self.opened_note = QLabel('')
        self.opened_note.setTextFormat(Qt.TextFormat.PlainText)
        self.opened_note.setObjectName('fieldNote')
        self.opened_note.setWordWrap(True)
        self.opened_note.setVisible(False)
        root.addWidget(self.opened_note)
        root.addWidget(collapsible_note(
            'File names\n'
            'The program recognises a key by its content and not by its file name. You can '
            'rename key files here or in your file manager and they will continue to work. To '
            'tell two keys apart, compare their fingerprints.\n\n'
            'Private keys\n'
            'Do not edit the content of a key file. Any change makes the key unusable, and the '
            'program cannot tell a wrong password from a damaged file. Always keep a backup. To '
            'change the password, use “Change password” on this page.\n\n'
            'Public keys\n'
            'Someone could replace a public key while it is being sent to you. The new key would '
            'look valid, but the person who replaced it could read what you encrypt. Compare the '
            'whole fingerprint with the owner in person or by voice before you use a new key.'))
        open_backup_row = QHBoxLayout()
        open_backup_row.addStretch(1)
        open_backup = QPushButton('Open backup folder')
        open_backup.clicked.connect(lambda: open_folder(BACKUP_DIR))
        open_backup_row.addWidget(open_backup)
        root.addLayout(open_backup_row)

        export_card = QFrame()
        export_card.setObjectName('card')
        export_layout = QVBoxLayout(export_card)
        export_title = QLabel('Export public key from private key')
        export_title.setObjectName('cardTitle')
        export_layout.addWidget(export_title)
        self.private_picker = KeyPicker(
            'Load private key…', 'Choose the private key', mode='private')
        export_layout.addWidget(self.private_picker)
        self.private_password = PasswordField('Private key password')
        export_layout.addWidget(self.private_password)
        self.export_button = QPushButton('Export public key')
        self.export_button.setObjectName('primaryButton')
        self.export_button.setEnabled(False)
        self.export_button.clicked.connect(self._export)
        export_layout.addWidget(self.export_button)
        root.addWidget(export_card)

        password_card = QFrame()
        password_card.setObjectName('card')
        password_layout = QVBoxLayout(password_card)
        password_title = QLabel('Change the password of a private key')
        password_title.setObjectName('cardTitle')
        password_layout.addWidget(password_title)
        password_note = QLabel('The key file is saved again with the new password. The old '
                               'password will no longer open it. The key itself does not change.')
        password_note.setObjectName('fieldNote')
        password_note.setWordWrap(True)
        password_layout.addWidget(password_note)
        self.change_picker = KeyPicker('Load private key…', 'Choose the private key',
                                       mode='private')
        password_layout.addWidget(self.change_picker)
        current_label = QLabel('Current password')
        current_label.setObjectName('fieldLabel')
        password_layout.addWidget(current_label)
        self.current_password = PasswordField('Current password')
        password_layout.addWidget(self.current_password)
        new_label = QLabel('New password')
        new_label.setObjectName('fieldLabel')
        password_layout.addWidget(new_label)
        self.new_password = PasswordChooser('New password', confirm=True)
        password_layout.addWidget(self.new_password)
        self.change_button = QPushButton('Change password')
        self.change_button.setObjectName('primaryButton')
        self.change_button.setEnabled(False)
        self.change_button.clicked.connect(self._change_password)
        password_layout.addWidget(self.change_button)
        root.addWidget(password_card)

        rename_card = QFrame()
        rename_card.setObjectName('card')
        rename_layout = QVBoxLayout(rename_card)
        rename_title = QLabel('Rename a key')
        rename_title.setObjectName('cardTitle')
        rename_layout.addWidget(rename_title)
        rename_note = QLabel('Gives a new name to the key and to the files created with it. '
                             'These are the public key, the private key, the QR image and the '
                             'information file. The keys continue to work.')
        rename_note.setObjectName('fieldNote')
        rename_note.setWordWrap(True)
        rename_layout.addWidget(rename_note)
        self.rename_picker = KeyPicker('Load key…', 'Choose the key to rename', mode='any')
        rename_layout.addWidget(self.rename_picker)
        self.rename_edit = QLineEdit()
        self.rename_edit.setPlaceholderText('New name, for example “work” or “personal”')
        rename_layout.addWidget(self.rename_edit)
        self.rename_button = QPushButton('Rename')
        self.rename_button.setObjectName('primaryButton')
        self.rename_button.setEnabled(False)
        self.rename_button.clicked.connect(self._rename)
        rename_layout.addWidget(self.rename_button)
        root.addWidget(rename_card)

        backup_card = QFrame()
        backup_card.setObjectName('card')
        accept_file_drops(backup_card, self._add_keys, highlight=backup_card)
        backup_layout = QVBoxLayout(backup_card)
        backup_title = QLabel('Back up keys')
        backup_title.setObjectName('cardTitle')
        backup_layout.addWidget(backup_title)
        backup_note = QLabel(
            'Choose the keys, or drag them here from the keys folder of the program. Each backup '
            'is saved in its own dated folder inside backup and never replaces an earlier one. '
            'Private keys stay protected by the password they have now.')
        backup_note.setObjectName('fieldNote')
        backup_note.setWordWrap(True)
        backup_layout.addWidget(backup_note)
        backup_buttons = QHBoxLayout()
        backup_selected = QPushButton('Choose keys to back up…')
        backup_selected.clicked.connect(self._choose_keys)
        backup_buttons.addWidget(backup_selected)
        backup_buttons.addStretch(1)
        backup_layout.addLayout(backup_buttons)

        # Keys chosen with "Choose keys to back up…" are listed here and only
        # backed up after the user confirms with "Back up selected keys".
        self._selected_keys: list = []
        self._key_chips: dict = {}
        self.selected_keys_layout = QVBoxLayout()
        self.selected_keys_layout.setSpacing(6)
        selected_keys_widget = QWidget()
        selected_keys_widget.setLayout(self.selected_keys_layout)
        backup_layout.addWidget(selected_keys_widget)
        self.selected_keys_note = QLabel(
            'Check the selected keys and confirm the backup with the button below. Use ✕ to '
            'remove one.')
        self.selected_keys_note.setObjectName('fieldNote')
        self.selected_keys_note.setWordWrap(True)
        self.selected_keys_note.setVisible(False)
        backup_layout.addWidget(self.selected_keys_note)
        confirm_row = QHBoxLayout()
        confirm_row.addStretch(1)
        self.clear_selected_button = QPushButton('Clear selection')
        self.clear_selected_button.clicked.connect(self._clear_selected_keys)
        self.backup_selected_button = QPushButton('Back up selected keys')
        self.backup_selected_button.setObjectName('primaryButton')
        self.backup_selected_button.clicked.connect(self._backup_selected)
        confirm_row.addWidget(self.clear_selected_button)
        confirm_row.addWidget(self.backup_selected_button)
        self.confirm_row_widget = QWidget()
        self.confirm_row_widget.setLayout(confirm_row)
        self.confirm_row_widget.setVisible(False)
        backup_layout.addWidget(self.confirm_row_widget)
        root.addWidget(backup_card)

        self.status = StatusStrip()
        self.status.clear_button.setVisible(True)
        self.status.clear_button.clicked.connect(self._clear_result)
        # Exports are saved automatically in the backup folder; "Open folder"
        # is enough, so there is no "Save as" here.
        self.status.save_as_button.setVisible(False)
        root.addWidget(self.status)
        root.addStretch(1)
        self.private_picker.changed.connect(
            lambda: self.export_button.setEnabled(self.private_picker.has_key()))
        # Removing the key also wipes the password typed for it.
        self.private_picker.clear_button.clicked.connect(self.private_password.clear)
        self.change_picker.clear_button.clicked.connect(self.current_password.clear)
        for signal in (self.change_picker.changed, self.current_password.edit.textChanged,
                       self.new_password.changed):
            signal.connect(self._validate_change)
        for signal in (self.rename_picker.changed, self.rename_edit.textChanged):
            signal.connect(self._validate_rename)

    def _clear_result(self):
        self.status.clear()

    def reset(self):
        """Wipe everything on this page (key, password, result, backup selection).
        Called when the user navigates away. Key files on disk are untouched."""
        self.opened_note.setVisible(False)
        self.private_picker.clear()
        self.private_password.clear()
        self.change_picker.clear()
        self.current_password.clear()
        self.new_password.clear()
        self.rename_picker.clear()
        self.rename_edit.clear()
        self.status.clear()
        self._clear_selected_keys()

    def open_file(self, path: str):
        """Load a private key opened from the system, ready for the actions of this page."""
        self.reset()
        for picker in (self.private_picker, self.change_picker, self.rename_picker):
            picker.load(path)
        ok = self.private_picker.has_key()
        self.opened_note.setProperty('state', 'ok' if ok else 'error')
        self.opened_note.setText(
            f'{os.path.basename(path)} is ready. You can export its public key, change its password '
            'or rename it. To open an encrypted file with this key, use Decrypt.' if ok else
            f'{os.path.basename(path)} cannot be used. The reason is shown below.')
        self.opened_note.style().unpolish(self.opened_note)
        self.opened_note.style().polish(self.opened_note)
        self.opened_note.setVisible(True)

    def _validate_change(self, *_):
        ok = (self.change_picker.has_key() and bool(self.current_password.text())
              and self.new_password.refresh())
        self.change_button.setEnabled(ok)

    def _validate_rename(self, *_):
        self.rename_button.setEnabled(self.rename_picker.has_key()
                                      and bool(self.rename_edit.text().strip()))

    def _change_password(self):
        if not self.new_password.confirm_weak(self):
            return
        answer = QMessageBox.question(
            self, 'Change the password?',
            'The private key file will be saved with the new password. The old password will no '
            'longer open it. Existing backups keep the old password.\n\n'
            'Have you stored the new password in a safe place?',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            result = change_key_password(self.change_picker.path_edit.text(),
                                         self.current_password.text(),
                                         self.new_password.text(), self.new_password.kind())
        except Exception as e:
            self.status.show_error(str(e))
            return
        self.current_password.clear()
        self.new_password.clear()
        self.change_picker.clear()
        self.status.show_success('Password changed', result['path'],
                                 f"SHA-256 fingerprint: {display_fingerprint(result['fingerprint'])}")

    def _rename(self):
        try:
            result = rename_key(self.rename_picker.path_edit.text(), self.rename_edit.text())
        except Exception as e:
            self.status.show_error(str(e))
            return
        self.rename_picker.clear()
        self.rename_edit.clear()
        count = len(result['files'])
        self.status.show_success(
            f"Key renamed to “{result['new_name']}”", result['files'][0] if result['files'] else '',
            f"{count} file{'s' if count != 1 else ''} renamed: "
            + ', '.join(os.path.basename(p) for p in result['files']))

    def _show_backup(self, result: dict):
        first = result['files'][0]
        count = result['count']
        key_label = 'key file' if count == 1 else 'key files'
        self.status.show_success(
            f'{count} {key_label} copied', first,
            f"Backup folder: {result['directory']}")

    def _choose_keys(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, 'Choose keys to back up', KEYS_DIR,
            'Keys (*.fss3key *.fss3pub *.pem);;All files (*)')
        if paths:
            self._add_keys(paths)

    def _add_keys(self, paths: list):
        keys_dir = os.path.normcase(os.path.realpath(KEYS_DIR))
        rejected = 0
        for raw in paths:
            path = os.path.abspath(raw)
            parent = os.path.normcase(os.path.realpath(os.path.dirname(path)))
            if parent != keys_dir or not path.lower().endswith(BACKUP_KEY_EXTS):
                rejected += 1
                continue
            if path in self._selected_keys:
                continue
            self._selected_keys.append(path)
            chip = FileChip(badge='KEY')
            chip.set_file(path)
            chip.cleared.connect(lambda p=path: self._remove_selected_key(p))
            self.selected_keys_layout.addWidget(chip)
            self._key_chips[path] = chip
        self._sync_selected_keys()
        if rejected:
            self.status.show_error(
                f'{rejected} file(s) not added. You can back up only keys stored in the keys folder of '
                'the program (.fss3key, .fss3pub and old .pem files).')
        else:
            self.status.setVisible(False)

    def _remove_selected_key(self, path: str):
        if path in self._selected_keys:
            self._selected_keys.remove(path)
        chip = self._key_chips.pop(path, None)
        if chip is not None:
            self.selected_keys_layout.removeWidget(chip)
            chip.deleteLater()
        self._sync_selected_keys()

    def _clear_selected_keys(self):
        for path in list(self._selected_keys):
            self._remove_selected_key(path)

    def _sync_selected_keys(self):
        has_keys = bool(self._selected_keys)
        self.selected_keys_note.setVisible(has_keys)
        self.confirm_row_widget.setVisible(has_keys)
        n = len(self._selected_keys)
        self.backup_selected_button.setText(
            'Back up selected key' if n == 1 else 'Back up selected keys')

    def _backup_selected(self):
        if not self._selected_keys:
            return
        try:
            self._show_backup(backup_keys(list(self._selected_keys)))
        except Exception as e:
            self.status.show_error(str(e))
            return
        self._clear_selected_keys()

    def _export(self):
        try:
            result = export_public_key(
                self.private_picker.path_edit.text(), self.private_password.text() or None)
        except Exception as e:
            self.status.show_error(str(e))
            return
        self.status.show_success('Public key exported', result['path'],
                                 f"SHA-256 fingerprint: {display_fingerprint(result['fingerprint'])}")


class AuditLogPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._full_log = ''
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(14)
        heading = QLabel('Audit log')
        heading.setObjectName('panelHeading')
        root.addWidget(heading)
        note = QLabel(('<b>The log records which operations were performed and when. It never '
                       'contains messages, file names, passwords or keys. Operations with keys '
                       'show only the short key reference.</b>'))
        note.setObjectName('panelSubheading')
        note.setWordWrap(True)
        root.addWidget(note)
        log_buttons = QHBoxLayout()
        log_buttons.addStretch(1)
        refresh = QPushButton('Refresh')
        refresh.clicked.connect(self.refresh)
        log_buttons.addWidget(refresh)
        open_logs = QPushButton('Open logs folder')
        open_logs.clicked.connect(lambda: open_folder(LOG_DIR))
        log_buttons.addWidget(open_logs)
        root.addLayout(log_buttons)
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText('Filter, for example FAILED, KEYS or DECRYPT')
        self.filter_edit.textChanged.connect(self._apply_filter)
        root.addWidget(self.filter_edit)
        self.viewer = QPlainTextEdit()
        self.viewer.setReadOnly(True)
        self.viewer.setObjectName('auditViewer')
        root.addWidget(self.viewer, 1)
        self.refresh()

    def refresh(self):
        self._full_log = get_audit_log()
        self._apply_filter()

    def _apply_filter(self):
        query = self.filter_edit.text().strip().lower()
        if not query:
            shown = self._full_log
        else:
            matches = [line for line in self._full_log.splitlines() if query in line.lower()]
            shown = '\n'.join(matches) if matches else 'No entries match this filter.'
        self.viewer.setPlainText(shown)
        # Jump to the most recent entries rather than leaving the view at the top.
        scrollbar = self.viewer.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())


def _soft_wrap(text: str, every: int = 10) -> str:
    """Insert zero-width spaces every N characters so QLabel word-wrap can
    break a single long unbroken token (like an LNURL string) instead of
    forcing the whole layout wide. Purely cosmetic — callers that need the
    real value (e.g. to copy to the clipboard) must keep using the original
    string, not this wrapped copy."""
    return '\u200b'.join(text[i:i + every] for i in range(0, len(text), every))


def credits_qr_pixmap(module_size: int = 5) -> QPixmap:
    quiet = 4
    side = (len(CREDITS_QR_MATRIX) + quiet * 2) * module_size
    image = QImage(side, side, QImage.Format.Format_RGB32)
    image.fill(0xffffffff)
    for row, bits in enumerate(CREDITS_QR_MATRIX):
        for column, bit in enumerate(bits):
            if bit == '1':
                x0 = (column + quiet) * module_size
                y0 = (row + quiet) * module_size
                for y in range(y0, y0 + module_size):
                    for x in range(x0, x0 + module_size):
                        image.setPixel(x, y, 0xff000000)
    return QPixmap.fromImage(image)


class FileTypesCard(QFrame):
    """Connects the FSS3 file types to this program in Windows, one by one."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('card')
        layout = QVBoxLayout(self)
        title = QLabel('Open files with a double click')
        title.setObjectName('cardTitle')
        layout.addWidget(title)
        note = QLabel('Windows shows these files with their own icon and opens them with this program. '
                      'The program loads the file in its page, then you type the password or confirm. '
                      'Remove the tick from the files you do not want to connect. Remove all of them '
                      'before you delete the program.')
        note.setObjectName('fieldNote')
        note.setWordWrap(True)
        layout.addWidget(note)
        self.boxes = []
        for entry in FILE_TYPES:
            box = TickBox(entry[3])
            box.clicked.connect(lambda _=False, b=box, e=entry: self._change(e, b.isChecked()))
            layout.addWidget(box)
            self.boxes.append(box)
        self.message = QLabel('')
        self.message.setTextFormat(Qt.TextFormat.PlainText)
        self.message.setObjectName('fieldNote')
        self.message.setWordWrap(True)
        layout.addWidget(self.message)
        self.use_this = QPushButton('Use this copy of the program')
        self.use_this.clicked.connect(self._use_this_copy)
        layout.addWidget(self.use_this, 0, Qt.AlignmentFlag.AlignLeft)
        self.refresh()

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def refresh(self, error: str = ''):
        lines, copies, chosen = [error] if error else [], [], []
        for entry, box in zip(FILE_TYPES, self.boxes):
            state = file_type_state(entry)
            box.setChecked(state['connected'])
            if state['copy'] and state['copy'] not in copies:
                copies.append(state['copy'])
            if state['connected'] and state['chosen']:
                chosen.append(entry[0])
        if copies:
            lines.append('These files now open with another copy of the program: ' + ', '.join(copies))
        if chosen:
            lines.append(f'You chose another program in Windows for {", ".join(chosen)}. To change it, '
                         'right click on one of these files, then choose Open with, Choose another '
                         'app, File Secure Suite and Always.')
        self.use_this.setVisible(bool(copies))
        self.message.setProperty('state', 'error' if error else '')
        self.message.setText('\n'.join(lines))
        self.message.style().unpolish(self.message)
        self.message.style().polish(self.message)
        self.message.setVisible(bool(lines))

    def _change(self, entry: tuple, on: bool):
        if on and file_type_state(entry)['other'] and QMessageBox.question(
                self, 'Change the program?',
                f'Another program opens {entry[0]} files now.\n\nOpen them with File Secure Suite '
                'instead?',
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            self.refresh()
            return
        self._apply([(entry, on)])

    def _use_this_copy(self):
        self._apply([(entry, True) for entry in FILE_TYPES if file_type_state(entry)['copy']])

    def _apply(self, changes: list):
        error = ''
        try:
            for entry, on in changes:
                choose_file_type(entry, on)
        except CryptoError as e:
            error = str(e)
        self.refresh(error)


class CreditsPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(12)
        heading = QLabel('About')
        heading.setObjectName('panelHeading')
        root.addWidget(heading)
        description = QLabel(
            '<b>File Secure Suite is a free and open source program that encrypts files and '
            'messages with a password or with public key cryptography.</b>')
        description.setObjectName('panelSubheading')
        description.setWordWrap(True)
        root.addWidget(description)
        why = QLabel(
            'Encryption\n'
            'Content is encrypted with AES-256-GCM. The encryption key is derived in one of two '
            'ways.\n'
            '• Password. Argon2id (RFC 9106) processes the password and HKDF-SHA-256 derives the '
            'key. Argon2id requires significant time and memory, which makes each attempt to '
            'guess a password more expensive.\n'
            '• Keys. A hybrid key exchange combines X25519 with ML-KEM-1024, the NIST '
            'post-quantum standard (FIPS 203). The two shared secrets are joined with the '
            'universal KEM combiner (draft-irtf-cfrg-hybrid-kems) and processed with '
            'HKDF-SHA-256. An attacker would have to break both algorithms to recover the key.\n\n'
            'AES-GCM also protects the integrity of the content, so any change to an encrypted '
            'file is detected during decryption. There is no backdoor and no master key.')
        why.setObjectName('fieldNote')
        why.setWordWrap(True)
        root.addWidget(why)
        root.addSpacing(10)

        features = QLabel(
            'Main features\n'
            '• Hybrid post-quantum key pairs with backup, public key export, password change and '
            'renaming\n'
            '• Contacts for the public keys you receive\n'
            '• Encryption with your own password, random characters or a passphrase\n'
            '• Encrypted text for emails and documents, found even inside a whole email or a '
            'quoted reply\n'
            '• Messages and files together in one encrypted file\n'
            '• Decryption of encrypted text, .fss3 and .b64 files, and emails (.eml and Outlook .msg)\n'
            '• Multi Files for up to 5 files in one operation\n'
            '• One folder, FSS_Data, for everything the program saves, with encrypted and decrypted '
            'files apart\n'
            '• Automatic saving never overwrites existing files\n'
            '• Audit log without messages, file names, passwords or keys\n'
            '• Drag and drop for files, keys and text\n'
            '• Icons and double click for encrypted files and keys in Windows\n'
            '• Old FSS1 and FSS2 files opened with the legacy engine (fss_core_1_1_1.py)')
        features.setWordWrap(True)
        root.addWidget(features)
        root.addSpacing(18)
        if IS_WINDOWS:
            root.addWidget(FileTypesCard())
            root.addSpacing(18)
        files_title = QLabel('Program files')
        files_title.setObjectName('cardTitle')
        root.addWidget(files_title)
        files_note = QLabel((
            f'File Secure Suite {APP_VERSION} is a packaged program. The two engines are compiled inside it '
            'and cannot be replaced from outside.\n'
            if FROZEN else
            f'File Secure Suite {APP_VERSION} consists of three files in the same folder. The FSS3 engine '
            'is required. Without the legacy engine the program works but cannot open old FSS1 '
            'and FSS2 files.\n') +
            f'• FileSecureSuite_{APP_VERSION.replace(".", "_")}.py contains the interface and the file handling\n'
            f'• fss_core_2_3_0.py is FSS3 engine {fss3.CORE_VERSION} and performs all FSS3 encryption and '
            'decryption\n' +
            (f'• fss_core_1_1_1.py is legacy engine {core.CORE_VERSION} and only reads old FSS1 and FSS2 files' if LEGACY_LOADED else
             '• The legacy engine fss_core_1_1_1.py is NOT LOADED. Old FSS1 and FSS2 files '
             'cannot be opened' + ('. Put fss_core_1_1_1.py next to the program and start it again.'
                         if LEGACY_PROBLEM == 'missing' else
                         f' (loading error: {LEGACY_PROBLEM}). Replace fss_core_1_1_1.py with a '
                         'good copy and start the program again.')) +
            ('' if FROZEN else '\nThe engines are loaded only from this folder.') +
            f'\n\nKeys, contacts, results, backups and the log are in the folder {DATA_DIR}. To move the '
            'program to another place, move this folder with it. Versions up to 3.5.2 kept these folders '
            'next to the program. To go on using them, close the program and move them into FSS_Data.')
        files_note.setObjectName('fieldNote')
        files_note.setWordWrap(True)
        root.addWidget(files_note)
        root.addSpacing(18)
        credits_title = QLabel('Credits')
        credits_title.setObjectName('cardTitle')
        root.addWidget(credits_title)
        credits = QLabel(
            'Passphrase word list: EFF Large Wordlist (English) by Joseph Bonneau, Electronic '
            'Frontier Foundation, CC BY 3.0 US (eff.org/dice). The four hyphenated words were '
            'removed.\n'
            'QR code generator: Project Nayuki, MIT License (nayuki.io).\n'
            'Cryptography: the Python “cryptography” library (pyca), Apache 2.0 / BSD.')
        credits.setObjectName('fieldNote')
        credits.setWordWrap(True)
        root.addWidget(credits)
        root.addSpacing(18)
        responsible_use_title = QLabel('Responsible use')
        responsible_use_title.setObjectName('cardTitle')
        root.addWidget(responsible_use_title)
        responsible_use = QLabel(
            'File Secure Suite protects private conversations, sensitive documents and personal '
            'data. Use it responsibly, within the law and with respect for the privacy of '
            'others. The software is open source and is provided as is, without warranty. The '
            'author is not liable for how it is used.')
        responsible_use.setObjectName('fieldNote')
        responsible_use.setWordWrap(True)
        root.addWidget(responsible_use)
        root.addSpacing(18)
        quote = QLabel(
            '<i>Secret is what you hide.<br>'
            'Private is what you choose to reveal.<br>'
            'Privacy is the power to selectively reveal oneself to the world.<br>'
            'You don’t need something to hide to need privacy.</i>')
        quote.setObjectName('fieldNote')
        quote.setWordWrap(True)
        root.addWidget(quote)
        attribution = QLabel('Inspired by Eric Hughes, A Cypherpunk’s Manifesto, 1993')
        attribution.setObjectName('fieldNote')
        attribution.setWordWrap(True)
        root.addWidget(attribution)
        root.addSpacing(18)
        support = QLabel('Support the project with a Lightning Network donation')
        support.setObjectName('cardTitle')
        root.addWidget(support)
        donation_card = QFrame()
        donation_card.setObjectName('card')
        donation_row = QHBoxLayout(donation_card)
        qr = QLabel()
        qr.setPixmap(credits_qr_pixmap(module_size=4))
        donation_row.addWidget(qr, 0, Qt.AlignmentFlag.AlignTop)
        donation_info = QVBoxLayout()
        address = QLabel(_soft_wrap(CREDITS_LNURL))
        address.setObjectName('fingerprint')
        address.setWordWrap(True)
        address.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        donation_info.addWidget(address)
        self.copy_address_button = QPushButton('Copy Lightning address')
        self.copy_address_button.clicked.connect(self._copy_address)
        donation_info.addWidget(self.copy_address_button)
        donation_info.addStretch(1)
        donation_row.addLayout(donation_info, 1)
        root.addWidget(donation_card)
        root.addStretch(1)

    def _copy_address(self):
        QGuiApplication.clipboard().setText(CREDITS_LNURL)
        _flash_button_text(self.copy_address_button, 'Copied')


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f'File Secure Suite {APP_VERSION}')
        self._waiting_file = ''
        self._wait_timer = QTimer(self)
        self._wait_timer.setInterval(400)
        self._wait_timer.timeout.connect(self._open_waiting_file)
        screen = QGuiApplication.primaryScreen()
        available = screen.availableGeometry() if screen else None
        initial_width = min(1050, int(available.width() * 0.9)) if available else 980
        initial_height = min(820, int(available.height() * 0.9)) if available else 780
        self.resize(max(560, initial_width), max(420, initial_height))
        self.setMinimumSize(560, 420)

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        sidebar = QWidget()
        sidebar.setObjectName('sidebar')
        sidebar.setMinimumWidth(145)
        sidebar.setMaximumWidth(300)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(16, 24, 16, 16)
        side_layout.setSpacing(6)

        app_label = QLabel('File Secure Suite')
        app_label.setObjectName('appLabel')
        app_label.setWordWrap(True)
        side_layout.addWidget(app_label)
        suite_caption = QLabel('PRIVATE ENCRYPTION')
        suite_caption.setObjectName('sidebarCaption')
        suite_caption.setWordWrap(True)
        side_layout.addWidget(suite_caption)
        side_layout.addSpacing(20)

        self.nav_keys = QPushButton('Key Generation')
        self.nav_keys.setObjectName('navItem')
        self.nav_keys.setCheckable(True)
        self.nav_keys.setChecked(True)
        self.nav_keys.setCursor(Qt.CursorShape.PointingHandCursor)

        self.nav_encrypt = QPushButton('Encrypt')
        self.nav_encrypt.setObjectName('navItem')
        self.nav_encrypt.setCheckable(True)
        self.nav_encrypt.setCursor(Qt.CursorShape.PointingHandCursor)

        self.nav_decrypt = QPushButton('Decrypt')
        self.nav_decrypt.setObjectName('navItem')
        self.nav_decrypt.setCheckable(True)
        self.nav_decrypt.setCursor(Qt.CursorShape.PointingHandCursor)

        self.nav_file = QPushButton('Multi Files')
        self.nav_file.setObjectName('navItem')
        self.nav_file.setCheckable(True)
        self.nav_file.setCursor(Qt.CursorShape.PointingHandCursor)

        self.nav_contacts = QPushButton('Contacts')
        self.nav_contacts.setObjectName('navItem')
        self.nav_contacts.setCheckable(True)
        self.nav_contacts.setCursor(Qt.CursorShape.PointingHandCursor)

        self.nav_management = QPushButton('Key Management')
        self.nav_management.setObjectName('navItem')
        self.nav_management.setCheckable(True)
        self.nav_management.setCursor(Qt.CursorShape.PointingHandCursor)

        self.nav_audit = QPushButton('Audit log')
        self.nav_audit.setObjectName('navItem')
        self.nav_audit.setCheckable(True)
        self.nav_audit.setCursor(Qt.CursorShape.PointingHandCursor)

        self.nav_credits = QPushButton('About')
        self.nav_credits.setObjectName('navItem')
        self.nav_credits.setCheckable(True)
        self.nav_credits.setCursor(Qt.CursorShape.PointingHandCursor)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_group.addButton(self.nav_keys)
        self.nav_group.addButton(self.nav_encrypt)
        self.nav_group.addButton(self.nav_decrypt)
        self.nav_group.addButton(self.nav_file)
        self.nav_group.addButton(self.nav_contacts)
        self.nav_group.addButton(self.nav_management)
        self.nav_group.addButton(self.nav_audit)
        self.nav_group.addButton(self.nav_credits)

        for b in (self.nav_keys, self.nav_encrypt, self.nav_decrypt, self.nav_file,
                  self.nav_contacts, self.nav_management, self.nav_audit, self.nav_credits):
            b.setMinimumHeight(42)
            side_layout.addWidget(b)

        side_layout.addStretch(1)
        version_label = QLabel(f'GUI {APP_VERSION}\nCore {fss3.CORE_VERSION}'
                               + (f'\n{LEGACY_STATE_TEXT}' if LEGACY_LOADED else ''))
        version_label.setObjectName('versionLabel')
        version_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side_layout.addWidget(version_label)
        if not LEGACY_LOADED:
            legacy_label = QLabel(LEGACY_STATE_TEXT)
            legacy_label.setObjectName('legacyMissing')
            legacy_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            legacy_label.setWordWrap(True)
            legacy_label.setStyleSheet('color: #d32f2f; font-weight: 600;')
            legacy_label.setToolTip('fss_core_1_1_1.py is not loaded. Old FSS1 and FSS2 files '
                                    'cannot be opened. The other functions work normally. See '
                                    'About.')
            side_layout.addWidget(legacy_label)

        self.stack = QStackedWidget()
        self.keys_panel = KeysPanel()
        self.encrypt_panel = ChatTextPanel('encrypt')
        self.decrypt_panel = ChatTextPanel('decrypt')
        self.file_panel = FilePanel()
        self.contacts_panel = ContactsPanel()
        for picker in (self.encrypt_panel.public_key, self.file_panel.rsa_enc_key):
            self.contacts_panel.contacts_changed.connect(picker.refresh_contacts)
        self.management_panel = KeyManagementPanel()
        self.audit_panel = AuditLogPanel()
        self.credits_panel = CreditsPanel()
        self.keys_page = self._scroll_page(self.keys_panel)
        self.encrypt_page = self._scroll_page(self.encrypt_panel)
        self.decrypt_page = self._scroll_page(self.decrypt_panel)
        self.file_page = self._scroll_page(self.file_panel)
        self.contacts_page = self._scroll_page(self.contacts_panel)
        self.management_page = self._scroll_page(self.management_panel)
        self.audit_page = self._scroll_page(self.audit_panel)
        self.credits_page = self._scroll_page(self.credits_panel)
        for page in (self.keys_page, self.encrypt_page, self.decrypt_page, self.file_page,
                     self.contacts_page, self.management_page, self.audit_page, self.credits_page):
            self.stack.addWidget(page)
        self._last_stack_page: Optional[QWidget] = self.stack.currentWidget()
        self.stack.currentChanged.connect(self._on_stack_changed)

        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.addWidget(sidebar)
        self.splitter.addWidget(self.stack)
        self.splitter.setStretchFactor(0, 0)
        self.splitter.setStretchFactor(1, 1)
        self.splitter.setSizes([190, max(370, initial_width - 190)])
        outer.addWidget(self.splitter, 1)

        self.nav_keys.toggled.connect(
            lambda checked: checked and self.stack.setCurrentWidget(self.keys_page))
        self.nav_encrypt.toggled.connect(
            lambda checked: self._show_text(checked, self.encrypt_panel, self.encrypt_page))
        self.nav_decrypt.toggled.connect(
            lambda checked: self._show_text(checked, self.decrypt_panel, self.decrypt_page))
        self.nav_file.toggled.connect(
            lambda checked: checked and self.stack.setCurrentWidget(self.file_page))
        self.nav_contacts.toggled.connect(self._show_contacts)
        self.nav_management.toggled.connect(
            lambda checked: checked and self.stack.setCurrentWidget(self.management_page))
        self.nav_audit.toggled.connect(self._show_audit)
        self.nav_credits.toggled.connect(
            lambda checked: checked and self.stack.setCurrentWidget(self.credits_page))

    def open_file(self, path: str):
        """Show a file opened from the system in its page. It waits while a dialog is open
        or an operation is running, so that nothing in progress is changed."""
        self._waiting_file = path
        if self.isMinimized():
            self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()
        self._open_waiting_file()

    def _open_waiting_file(self):
        path = self._waiting_file
        if not path:
            return
        if (QApplication.activeModalWidget() is not None
                or self.decrypt_panel._thread is not None):
            if not self._wait_timer.isActive():
                self._wait_timer.start()
            return
        self._wait_timer.stop()
        self._waiting_file = ''
        extension = os.path.splitext(path)[1].lower()
        if extension == KEY_PUBLIC_EXT:
            button, panel, page = self.nav_contacts, self.contacts_panel, self.contacts_page
        elif extension == KEY_PRIVATE_EXT:
            button, panel, page = self.nav_management, self.management_panel, self.management_page
        else:
            button, panel, page = self.nav_decrypt, self.decrypt_panel, self.decrypt_page
        button.setChecked(True)
        page.verticalScrollBar().setValue(0)
        panel.open_file(path)

    @staticmethod
    def _scroll_page(panel: QWidget) -> QScrollArea:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(panel)
        return scroll

    def _show_contacts(self, checked: bool):
        if checked:
            self.contacts_panel.refresh()
            self.stack.setCurrentWidget(self.contacts_page)

    def _show_audit(self, checked: bool):
        if checked:
            self.audit_panel.refresh()
            self.stack.setCurrentWidget(self.audit_page)

    def _show_text(self, checked: bool, panel, page):
        if checked:
            panel.clear_transient_error()
            self.stack.setCurrentWidget(page)

    def _on_stack_changed(self, _index: int):
        if self._last_stack_page is self.keys_page and self.stack.currentWidget() is not self.keys_page:
            self.keys_panel.generate_card.result.clear()
        if (self._last_stack_page is self.management_page
                and self.stack.currentWidget() is not self.management_page):
            self.management_panel.reset()
        if (self._last_stack_page is self.contacts_page
                and self.stack.currentWidget() is not self.contacts_page):
            self.contacts_panel.reset()
        if self.stack.currentWidget() is self.encrypt_page:
            self.encrypt_panel.public_key.refresh_contacts()
        elif self.stack.currentWidget() is self.file_page:
            self.file_panel.rsa_enc_key.refresh_contacts()
        self._last_stack_page = self.stack.currentWidget()

# Point sizes avoid invalid font metrics on some Qt platforms.
APP_STYLESHEET = """
* {
    font-family: "Inter", "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", "Noto Sans", sans-serif;
    font-size: 10.5pt;
    color: #172033;
}
QMainWindow, QWidget {
    background-color: #f4f7fb;
}
#sidebar {
    background-color: #0f172a;
    border-right: 1px solid #1e293b;
}
#appLabel {
    background: transparent;
    font-size: 15pt;
    font-weight: 700;
    color: #ffffff;
}
#sidebarCaption {
    background: transparent;
    font-size: 8pt;
    font-weight: 700;
    letter-spacing: 1px;
    color: #7dd3fc;
}
#versionLabel {
    background: transparent;
    font-size: 8.5pt;
    color: #94a3b8;
}
QSplitter::handle {
    background-color: #dbe3ec;
    width: 5px;
}
QSplitter::handle:hover {
    background-color: #60a5fa;
}
QPushButton#navItem, QPushButton#navDisabled {
    text-align: left;
    padding: 10px 14px;
    border-radius: 8px;
    border: none;
    background: transparent;
    color: #cbd5e1;
    font-size: 10.5pt;
    font-weight: 600;
}
QPushButton#navItem:hover {
    background-color: #1e293b;
    color: #ffffff;
}
QPushButton#navItem:checked {
    background-color: #2563eb;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#navDisabled {
    color: #64748b;
}
#panelHeading {
    font-size: 21pt;
    font-weight: 700;
    color: #0f172a;
}
#panelSubheading {
    font-size: 10.5pt;
    color: #64748b;
}
#phaseBadge {
    background-color: #dbeafe;
    color: #1d4ed8;
    border: 1px solid #bfdbfe;
    border-radius: 10px;
    padding: 3px 11px;
    font-size: 9pt;
    font-weight: 700;
}
#fieldLabel {
    font-size: 10pt;
    font-weight: 700;
    color: #334155;
    margin-top: 6px;
}
#fieldNote {
    font-size: 9.5pt;
    color: #64748b;
}
#fieldNote[state="error"] {
    color: #b42318;
    font-weight: 600;
}
#fieldNote[state="ok"] {
    color: #067647;
    font-weight: 600;
}
#fieldNote[state="weak"] {
    color: #b45309;
    font-weight: 600;
}
#cardTitle {
    font-size: 12pt;
    font-weight: 700;
    color: #0f172a;
}
#card, #resultCard {
    background-color: #ffffff;
    border: 1px solid #d8e0ea;
    border-radius: 12px;
}
#modeToggle {
    background-color: #e8eef6;
    border: 1px solid #d8e0ea;
    border-radius: 10px;
    padding: 3px;
}
QPushButton#modeLeft, QPushButton#modeRight {
    border: none;
    background: transparent;
    padding: 9px 24px;
    border-radius: 7px;
    color: #64748b;
    font-weight: 700;
    font-size: 10.5pt;
}
QPushButton#modeLeft:hover, QPushButton#modeRight:hover {
    color: #1d4ed8;
}
QPushButton#modeLeft:checked, QPushButton#modeRight:checked {
    background-color: #2563eb;
    color: #ffffff;
}
QPushButton#checkToggle {
    text-align: left;
    background-color: #f8fafc;
    border: 1px solid #d8e0ea;
    border-radius: 8px;
    padding: 10px 14px;
    font-size: 10pt;
    font-weight: 600;
    color: #334155;
}
QPushButton#checkToggle:hover {
    border-color: #93c5fd;
    color: #1d4ed8;
}
QPushButton#checkToggle:checked {
    background-color: #eff6ff;
    border-color: #60a5fa;
    color: #1d4ed8;
}
#dropZone {
    background-color: #f8fafc;
    border: 2px dashed #b8c5d4;
    border-radius: 12px;
    padding: 20px;
}
QLineEdit[dragActive="true"], QFrame#card[dragActive="true"] {
    border: 2px dashed #2563eb;
    background-color: #eff6ff;
}
#dropZone[dragActive="true"] {
    border: 2px dashed #2563eb;
    background-color: #eff6ff;
}
#dropIcon {
    font-size: 25pt;
    font-weight: 300;
    color: #3b82f6;
}
#dropHint {
    font-size: 13pt;
    font-weight: 700;
    color: #0f172a;
}
#dropSub {
    font-size: 10pt;
    color: #64748b;
}
QPushButton#browseButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 9px 18px;
    font-weight: 700;
    font-size: 10pt;
}
QPushButton#browseButton:hover {
    border-color: #60a5fa;
    color: #1d4ed8;
    background-color: #eff6ff;
}
#fileChip {
    background-color: #ffffff;
    border: 1px solid #d8e0ea;
    border-radius: 9px;
}
#fileTypeBadge {
    background-color: #dbeafe;
    color: #1d4ed8;
    border-radius: 5px;
    padding: 4px 6px;
    font-size: 7.5pt;
    font-weight: 800;
}
#fileChipName {
    font-weight: 700;
    font-size: 10.5pt;
    color: #172033;
}
#fileChipSize {
    color: #64748b;
    font-size: 9.5pt;
}
QToolButton#fileChipRemove {
    border: none;
    background: transparent;
    color: #64748b;
    font-weight: 700;
    font-size: 12pt;
    padding: 2px 8px;
}
QToolButton#fileChipRemove:hover {
    color: #b42318;
    background-color: #fef2f2;
}
QLineEdit, QComboBox, QPlainTextEdit {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 9px 11px;
    font-size: 10pt;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
}
QLineEdit:hover, QComboBox:hover, QPlainTextEdit:hover {
    border-color: #94a3b8;
}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {
    border: 1.5px solid #3b82f6;
}
QLineEdit[readOnly="true"] {
    color: #475569;
    background-color: #f8fafc;
}
QComboBox::drop-down {
    border: none;
    width: 28px;
}
QComboBox QAbstractItemView {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    selection-background-color: #dbeafe;
    selection-color: #1e3a8a;
    padding: 4px;
}
QToolButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 10pt;
}
QToolButton:hover {
    border-color: #60a5fa;
    color: #1d4ed8;
}
QToolButton:checked {
    border-color: #60a5fa;
    color: #1d4ed8;
    background-color: #eff6ff;
}
#fingerprint {
    font-family: "Cascadia Mono", "SFMono-Regular", "Consolas", "Noto Sans Mono", monospace;
    font-size: 9pt;
    color: #64748b;
}
#fingerprint[state="ok"] {
    color: #0f766e;
}
#fingerprint[state="error"] {
    color: #b42318;
}
QPushButton#primaryButton {
    background-color: #2563eb;
    color: #ffffff;
    border: 1px solid #2563eb;
    border-radius: 9px;
    padding: 13px;
    font-size: 11.5pt;
    font-weight: 700;
    margin-top: 6px;
}
QPushButton#primaryButton:hover {
    background-color: #1d4ed8;
    border-color: #1d4ed8;
    color: #ffffff;
}
QPushButton#primaryButton:pressed {
    background-color: #1e40af;
    border-color: #1e40af;
}
QPushButton#primaryButton:disabled {
    background-color: #e2e8f0;
    border-color: #e2e8f0;
    color: #94a3b8;
}
QProgressBar {
    background-color: #dbe3ec;
    border: none;
    border-radius: 4px;
    height: 8px;
    color: transparent;
}
QProgressBar::chunk {
    background-color: #2563eb;
    border-radius: 4px;
}
#statusStrip {
    border-radius: 10px;
    padding: 2px;
}
#statusStrip[state="success"] {
    background-color: #ecfdf5;
    border: 1px solid #a7f3d0;
}
#statusStrip[state="error"] {
    background-color: #fef2f2;
    border: 1px solid #fecaca;
}
#statusTitle {
    font-weight: 700;
    font-size: 11.5pt;
    color: #0f172a;
}
#statusStrip[state="success"] #statusTitle {
    color: #047857;
}
#statusStrip[state="error"] #statusTitle {
    color: #b42318;
}
#statusDetail {
    color: #475569;
    font-size: 9.5pt;
}
QPushButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 9px 14px;
    font-size: 10pt;
    font-weight: 600;
}
QPushButton:hover {
    border-color: #60a5fa;
    color: #1d4ed8;
    background-color: #f8fbff;
}
QPushButton:pressed {
    background-color: #eff6ff;
}
QPushButton:disabled {
    background-color: #f1f5f9;
    color: #94a3b8;
    border-color: #e2e8f0;
}
QScrollArea {
    border: none;
    background: transparent;
}
QScrollArea > QWidget > QWidget {
    background-color: #f4f7fb;
}
QScrollBar:vertical {
    background: transparent;
    width: 20px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #b8c5d4;
    border-radius: 9px;
    min-height: 36px;
}
QScrollBar::handle:vertical:hover {
    background: #94a3b8;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background: transparent;
    height: 20px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: #b8c5d4;
    border-radius: 9px;
    min-width: 36px;
}
QScrollBar::handle:horizontal:hover {
    background: #94a3b8;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
QLabel, QWidget#transparentRow {
    background-color: transparent;
}
QCheckBox {
    background-color: transparent;
    font-size: 10pt;
    font-weight: 600;
    color: #334155;
    spacing: 8px;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 1px solid #94a3b8;
    border-radius: 4px;
    background-color: #ffffff;
}
QCheckBox::indicator:hover {
    border-color: #2563eb;
}
QCheckBox::indicator:checked {
    background-color: #2563eb;
    border-color: #2563eb;
}
QToolButton#linkButton {
    border: none;
    background: transparent;
    color: #2563eb;
    font-weight: 600;
    padding: 0px;
}
QToolButton#linkButton:hover {
    color: #1d4ed8;
    text-decoration: underline;
}
QProgressBar#strengthBar {
    border: none;
    border-radius: 3px;
    background-color: #e2e8f0;
    max-height: 6px;
}
QProgressBar#strengthBar::chunk {
    border-radius: 3px;
    background-color: #94a3b8;
}
QProgressBar#strengthBar[level="weak"]::chunk {
    background-color: #dc2626;
}
QProgressBar#strengthBar[level="medium"]::chunk {
    background-color: #d97706;
}
QProgressBar#strengthBar[level="strong"]::chunk {
    background-color: #16a34a;
}
"""


def main():
    app = QApplication(sys.argv[:1])
    path = file_to_open(sys.argv[1:])
    if path and RunningWindow.send(path):
        return
    _cleanup_stale_temp_files()
    update_file_types()
    if IS_WINDOWS:
        try:        # its own icon in the taskbar, also when started with Python
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('FileSecureSuite.Desktop')
        except Exception:
            pass
    if os.path.isfile(PROGRAM_ICON):
        app.setWindowIcon(QIcon(PROGRAM_ICON))
    base_font = QFont('Segoe UI', 10)
    base_font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    app.setFont(base_font)
    app.setStyleSheet(APP_STYLESHEET)
    window = MainWindow()
    window.show()
    running = RunningWindow(window)
    running.file_received.connect(window.open_file)
    running.listen()
    if path:
        window.open_file(path)
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
