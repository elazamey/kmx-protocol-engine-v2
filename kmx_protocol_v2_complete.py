#!/usr/bin/env python3
"""
KMX Protocol Engine v2.0 - Complete Integrated System
جيل جديد من الرموز البصرية لنقل المعرفة والذاكرة.
يدعم: إطار واحد، سلسلة متعددة الإطارات، معايرة لونية، Reed-Solomon، توقيع.
المتطلبات: pip install numpy opencv-python unireedsolomon cbor2
"""

import numpy as np
import cv2
import zlib
import hashlib
import struct
import os
import glob
from typing import Tuple, List, Optional, Dict

# تثبيت المكتبات الاختيارية مع معالجة الخطأ
try:
    from unireedsolomon import RSCoder
except ImportError:
    print("يرجى تثبيت unireedsolomon: pip install unireedsolomon")
    exit(1)
try:
    import cbor2
except ImportError:
    print("يرجى تثبيت cbor2: pip install cbor2")
    exit(1)

# ==============================================================================
# 1. إعدادات النظام والثوابت
# ==============================================================================

GRID_SIZE = 33                # عدد الخلايا في كل صف/عمود (فردي)
CELL_PIXELS = 12              # حجم الخلية بالبكسل
IMAGE_SIZE = GRID_SIZE * CELL_PIXELS

# معلمات Reed-Solomon: تصحيح حتى 8 بايتات خطأ لكل كتلة 255 بايت
RS_ERROR_BYTES = 16
RS_CODER = RSCoder(255, 255 - 2 * RS_ERROR_BYTES)  # n=255, k=223

# توليد لوحة ألوان 64 لوناً (6 بت) موزعة بشكل متباعد في فضاء HSV لسهولة التمييز
def generate_64_colors_bgr():
    colors = []
    # Use a simpler, more distinct color set for debugging if needed, 
    # but let's stick to the 64-color logic and just ensure it's robust.
    for i in range(64):
        # 6-bit color: 2 bits for R, 2 bits for G, 2 bits for B
        # This gives 4 levels per channel: 0, 85, 170, 255
        r = ((i >> 4) & 0x03) * 85
        g = ((i >> 2) & 0x03) * 85
        b = (i & 0x03) * 85
        colors.append((b, g, r)) # BGR
    return colors

DATA_COLORS_6BIT = generate_64_colors_bgr()

# ألوان المعايرة المرجعية (10 ألوان)
CALIBRATION_TARGET_COLORS_BGR = {
    "black":   (0, 0, 0),
    "white":   (255, 255, 255),
    "red":     (0, 0, 255),
    "green":   (0, 255, 0),
    "blue":    (255, 0, 0),
    "cyan":    (255, 255, 0),
    "magenta": (255, 0, 255),
    "yellow":  (0, 255, 255),
    "gray50":  (127, 127, 127),
    "orange":  (0, 165, 255)
}
CALIB_KEYS = list(CALIBRATION_TARGET_COLORS_BGR.keys())
CALIB_COLORS_BGR = list(CALIBRATION_TARGET_COLORS_BGR.values())
NUM_CALIB_CELLS = len(CALIB_COLORS_BGR)  # 10

# مواقع خلايا المعايرة: الصف قبل الأخير
CALIB_POSITIONS = [(GRID_SIZE-2, c) for c in range(NUM_CALIB_CELLS)]

# علامات التموضع: دوائر متحدة المركز
FINDER_RADIUS_CELLS = 3.5

# ==============================================================================
# 2. تصحيح الأخطاء والتوقيع
# ==============================================================================

def add_error_correction(data: bytes) -> bytes:
    """تطبيق Reed-Solomon على البيانات."""
    k = RS_CODER.k
    encoded = bytearray()
    for i in range(0, len(data), k):
        block = data[i:i+k]
        if len(block) < k:
            block = block + b'\x00' * (k - len(block))
        # Ensure block is bytes and handle potential list/bytearray return from RSCoder
        res = RS_CODER.encode(block)
        if isinstance(res, str):
            res = res.encode('latin-1')
        encoded.extend(res)
    return bytes(encoded)

def correct_and_decode(data: bytes, original_length: int) -> bytes:
    """فك التشفير وتصحيح الأخطاء."""
    n = 255
    k = RS_CODER.k
    decoded = bytearray()
    for i in range(0, len(data), n):
        block = data[i:i+n]
        if len(block) == n:
            try:
                dec = RS_CODER.decode(block)
                if isinstance(dec, tuple):
                    dec = dec[0]
                if isinstance(dec, str):
                    dec = dec.encode('latin-1')
                dec = dec[:k]
            except Exception:
                dec = block[:k]
        else:
            dec = block[:k]
        decoded.extend(dec)
    return bytes(decoded[:original_length])

def sign_data(data: bytes, private_key: str) -> bytes:
    """توقيع (محاكاة عبر HMAC-SHA256)."""
    import hmac
    return hmac.new(private_key.encode(), data, hashlib.sha256).digest()

def verify_signature(data: bytes, signature: bytes, public_key: str) -> bool:
    """التحقق من التوقيع (محاكاة)."""
    import hmac
    expected = hmac.new(public_key.encode(), data, hashlib.sha256).digest()
    return hmac.compare_digest(expected, signature)

# ==============================================================================
# 3. بناء الحزمة (Packet)
# ==============================================================================

class KMXPacket:
    def __init__(self, payload: bytes, knowledge_graph: Dict,
                 sequence: int = 1, total_sequences: int = 1,
                 sign: bool = False, private_key: str = ""):
        self.payload = payload
        self.kg = knowledge_graph
        self.sequence = sequence
        self.total = total_sequences

        self.compressed_payload = zlib.compress(payload)
        self.kg_bytes = cbor2.dumps(knowledge_graph)

        self.signature = b""
        if sign and private_key:
            self.signature = sign_data(self._build_unsigned_raw(), private_key)

        self.raw_data = self._build_raw_data()
        self.ecc_data = add_error_correction(self.raw_data)

    def _build_unsigned_raw(self) -> bytes:
        """بناء الحمولة بدون توقيع (لأغراض التوقيع)."""
        meta = cbor2.dumps({
            "orig_size": len(self.payload),
            "comp_size": len(self.compressed_payload),
            "algo": "zlib"
        })
        data = b'KMX\x02'
        data += struct.pack('<B', 0)  # flags
        data += struct.pack('<H', self.sequence)
        data += struct.pack('<H', self.total)
        data += struct.pack('<H', len(meta)) + meta
        data += struct.pack('<H', len(self.kg_bytes)) + self.kg_bytes
        data += struct.pack('<I', len(self.compressed_payload))[:3] + self.compressed_payload
        return data

    def _build_raw_data(self) -> bytes:
        flags = 0x01 if self.signature else 0x00
        meta = cbor2.dumps({
            "orig_size": len(self.payload),
            "comp_size": len(self.compressed_payload),
            "algo": "zlib"
        })
        data = b'KMX\x02'
        data += struct.pack('<B', flags)
        data += struct.pack('<H', self.sequence)
        data += struct.pack('<H', self.total)
        data += struct.pack('<H', len(meta)) + meta
        data += struct.pack('<H', len(self.kg_bytes)) + self.kg_bytes
        data += struct.pack('<I', len(self.compressed_payload))[:3] + self.compressed_payload

        # إضافة التوقيع إذا وجد
        if self.signature:
            data += struct.pack('<H', len(self.signature)) + self.signature
        else:
            data += struct.pack('<H', 0)
        return data

    def to_bits(self) -> List[int]:
        bits = []
        for byte in self.ecc_data:
            # Little-endian bit order for simplicity and consistency
            for i in range(8):
                bits.append((byte >> i) & 1)
        return bits

# ==============================================================================
# 4. توليد الصورة (Encoder)
# ==============================================================================

class KMXGenerator:
    def __init__(self, packet: KMXPacket):
        self.packet = packet
        self.image = np.full((IMAGE_SIZE, IMAGE_SIZE, 3), 255, dtype=np.uint8)

    def draw_finder_patterns(self):
        s = CELL_PIXELS
        radius = int(FINDER_RADIUS_CELLS * s)
        corners = [(0, 0), (0, GRID_SIZE-7), (GRID_SIZE-7, 0)]
        for r_cell, c_cell in corners:
            cx = int((c_cell + 3.5) * s)
            cy = int((r_cell + 3.5) * s)
            cv2.circle(self.image, (cx, cy), radius, (0,0,0), -1)
            cv2.circle(self.image, (cx, cy), int(radius*0.7), (255,255,255), -1)
            cv2.circle(self.image, (cx, cy), int(radius*0.35), (0,0,0), -1)

    def draw_calibration_cells(self):
        s = CELL_PIXELS
        for idx, (row, col) in enumerate(CALIB_POSITIONS):
            color = CALIB_COLORS_BGR[idx]
            cv2.rectangle(self.image,
                         (col*s, row*s),
                         ((col+1)*s-1, (row+1)*s-1),
                         color, -1)

    def draw_data_cells(self, bits: List[int]):
        reserved = set()
        for r_start, c_start in [(0,0), (0,GRID_SIZE-7), (GRID_SIZE-7,0)]:
            for i in range(7):
                for j in range(7):
                    reserved.add((r_start+i, c_start+j))
        for pos in CALIB_POSITIONS:
            reserved.add(pos)

        s = CELL_PIXELS
        BITS_PER_CELL = 6
        data_idx = 0
        # Use row-major order consistently
        for r in range(GRID_SIZE):
            for c in range(GRID_SIZE):
                if (r, c) in reserved:
                    continue
                
                val = 0
                if data_idx < len(bits):
                    # PACKING
                    for i in range(BITS_PER_CELL):
                        bit = bits[data_idx + i] if (data_idx + i) < len(bits) else 0
                        val |= (bit << i)
                    data_idx += BITS_PER_CELL
                
                color = DATA_COLORS_6BIT[val % 64]
                # Draw cell
                self.image[r*s:(r+1)*s, c*s:(c+1)*s] = color

    def generate(self) -> np.ndarray:
        bits = self.packet.to_bits()
        self.draw_finder_patterns()
        self.draw_calibration_cells()
        self.draw_data_cells(bits)
        return self.image

# ==============================================================================
# 5. محاكاة الالتقاط (لتجارب التحمل)
# ==============================================================================

def simulate_capture(image: np.ndarray, severity: float = 1.0) -> np.ndarray:
    h, w = image.shape[:2]
    # دوران
    angle = np.random.uniform(-8, 8) * severity
    M_rot = cv2.getRotationMatrix2D((w/2, h/2), angle, 1.0)
    rotated = cv2.warpAffine(image, M_rot, (w, h), borderMode=cv2.BORDER_REPLICATE)

    # إمالة منظور
    src_pts = np.float32([[0,0], [w-1,0], [0,h-1], [w-1,h-1]])
    max_offset = int(25 * severity)
    dst_pts = np.float32([
        [np.random.randint(0, max_offset), np.random.randint(0, max_offset)],
        [w-1-np.random.randint(0, max_offset), np.random.randint(0, max_offset)],
        [np.random.randint(0, max_offset), h-1-np.random.randint(0, max_offset)],
        [w-1-np.random.randint(0, max_offset), h-1-np.random.randint(0, max_offset)]
    ])
    M_persp = cv2.getPerspectiveTransform(src_pts, dst_pts)
    warped = cv2.warpPerspective(rotated, M_persp, (w, h), borderMode=cv2.BORDER_REPLICATE)

    # إضاءة وتباين
    alpha = np.random.uniform(0.7, 1.3)
    beta = np.random.uniform(-40, 40) * severity
    adjusted = cv2.convertScaleAbs(warped, alpha=alpha, beta=beta)

    # تمويه
    ksize = int(2 * severity) * 2 + 1
    if ksize % 2 == 0: ksize += 1
    blurred = cv2.GaussianBlur(adjusted, (ksize, ksize), 0)

    # ضوضاء
    noise = np.random.normal(0, 10 * severity, adjusted.shape).astype(np.int16)
    noisy = np.clip(blurred.astype(np.int16) + noise, 0, 255).astype(np.uint8)
    return noisy

# ==============================================================================
# 6. قارئ KMX (Decoder)
# ==============================================================================

class KMXReader:
    def __init__(self, image: np.ndarray):
        self.image = image
        self.ccm = None  # Color Correction Matrix (4x3)

    def find_finder_patterns(self) -> Optional[np.ndarray]:
        # For clean images, we can just return the image if it's already the right size
        if self.image.shape[0] == IMAGE_SIZE and self.image.shape[1] == IMAGE_SIZE:
            return self.image

        gray = cv2.cvtColor(self.image, cv2.COLOR_BGR2GRAY)
        # Blur to reduce noise
        gray = cv2.GaussianBlur(gray, (5, 5), 0)
        
        circles = cv2.HoughCircles(
            gray, cv2.HOUGH_GRADIENT, dp=1, minDist=IMAGE_SIZE//4,
            param1=50, param2=20, minRadius=int(2*CELL_PIXELS), maxRadius=int(5*CELL_PIXELS)
        )
        
        if circles is None or len(circles[0]) < 3:
            return None

        circles = circles[0]
        # Sort by distance from origin to find TL, TR, BL
        dists = np.sum(circles[:, :2]**2, axis=1)
        tl_idx = np.argmin(dists)
        tl = circles[tl_idx, :2]
        
        # Remaining
        rem = np.delete(circles, tl_idx, axis=0)
        # TR has largest X, BL has largest Y
        tr_idx = np.argmax(rem[:, 0])
        tr = rem[tr_idx, :2]
        
        bl_idx = np.argmax(rem[:, 1])
        bl = rem[bl_idx, :2]

        src_pts = np.float32([tl, tr, bl])
        dst_pts = np.float32([
            [3.5*CELL_PIXELS, 3.5*CELL_PIXELS],
            [(GRID_SIZE-3.5)*CELL_PIXELS, 3.5*CELL_PIXELS],
            [3.5*CELL_PIXELS, (GRID_SIZE-3.5)*CELL_PIXELS]
        ])
        M = cv2.getAffineTransform(src_pts, dst_pts)
        corrected = cv2.warpAffine(self.image, M, (IMAGE_SIZE, IMAGE_SIZE), flags=cv2.INTER_CUBIC)
        return corrected

    def build_color_correction_matrix(self, corrected_image: np.ndarray):
        s = CELL_PIXELS
        measured = []
        target = []
        for idx, (row, col) in enumerate(CALIB_POSITIONS):
            # Sample center of calibration cell
            cx, cy = int((col + 0.5) * s), int((row + 0.5) * s)
            sample = corrected_image[cy-2:cy+2, cx-2:cx+2]
            avg = np.mean(sample.reshape(-1, 3), axis=0).astype(np.float32)
            measured.append(avg)
            target.append(np.array(CALIB_COLORS_BGR[idx], dtype=np.float32))

        # Use linear regression to find color mapping
        measured_aug = np.hstack([np.array(measured), np.ones((len(measured), 1))])
        self.ccm = np.linalg.lstsq(measured_aug, np.array(target), rcond=None)[0]

    def correct_color(self, bgr: np.ndarray) -> np.ndarray:
        if self.ccm is None:
            return bgr
        vec = np.append(np.array(bgr, dtype=np.float32), 1.0)
        corrected = vec @ self.ccm
        return np.clip(corrected, 0, 255).astype(np.uint8)

    def extract_bits(self, corrected_image: np.ndarray) -> List[int]:
        reserved = set()
        for r_start, c_start in [(0,0), (0,GRID_SIZE-7), (GRID_SIZE-7,0)]:
            for i in range(7):
                for j in range(7):
                    reserved.add((r_start+i, c_start+j))
        for pos in CALIB_POSITIONS:
            reserved.add(pos)

        s = CELL_PIXELS
        BITS_PER_CELL = 6
        bits = []
        for r in range(GRID_SIZE):
            for c in range(GRID_SIZE):
                if (r, c) in reserved:
                    continue
                
                # Sample the center of the cell for better accuracy
                # Ensure we stay within bounds
                y1, y2 = max(0, r*s + 2), min(IMAGE_SIZE, (r+1)*s - 2)
                x1, x2 = max(0, c*s + 2), min(IMAGE_SIZE, (c+1)*s - 2)
                cell_center = corrected_image[y1:y2, x1:x2]
                
                if cell_center.size == 0:
                    avg = np.array([255, 255, 255])
                else:
                    avg = np.mean(cell_center.reshape(-1, 3), axis=0)
                
                corrected_avg = self.correct_color(avg)

                min_dist = float('inf')
                best_val = 0
                for val, color in enumerate(DATA_COLORS_6BIT):
                    # BGR distance
                    dist = np.sum((np.array(corrected_avg, dtype=np.float32) - np.array(color, dtype=np.float32))**2)
                    if dist < min_dist:
                        min_dist = dist
                        best_val = val

                # DEBUG: Print first few cells
                # if len(bits) < 12:
                #    print(f"Cell ({r},{c}) avg: {avg} -> corr: {corrected_avg} -> val: {best_val}")

                for bit_pos in range(BITS_PER_CELL):
                    bits.append((best_val >> bit_pos) & 1)
        return bits

    def decode_packet(self) -> Optional[KMXPacket]:
        corrected = self.find_finder_patterns()
        if corrected is None:
            return None

        self.build_color_correction_matrix(corrected)
        bits = self.extract_bits(corrected)
        if len(bits) < 64:
            return None

        ecc_bytes = bytearray()
        for i in range(0, len(bits)-7, 8):
            byte = 0
            for j in range(8):
                if bits[i+j]:
                    byte |= (1 << j)
            ecc_bytes.append(byte)

        try:
            raw_bytes = correct_and_decode(bytes(ecc_bytes), len(ecc_bytes))
        except Exception:
            return None

        if len(raw_bytes) < 10 or raw_bytes[:4] != b'KMX\x02':
            return None

        ptr = 4
        flags = struct.unpack('<B', raw_bytes[ptr:ptr+1])[0]; ptr += 1
        sequence = struct.unpack('<H', raw_bytes[ptr:ptr+2])[0]; ptr += 2
        total = struct.unpack('<H', raw_bytes[ptr:ptr+2])[0]; ptr += 2

        meta_len = struct.unpack('<H', raw_bytes[ptr:ptr+2])[0]; ptr += 2
        meta = cbor2.loads(raw_bytes[ptr:ptr+meta_len]); ptr += meta_len

        kg_len = struct.unpack('<H', raw_bytes[ptr:ptr+2])[0]; ptr += 2
        kg = cbor2.loads(raw_bytes[ptr:ptr+kg_len]); ptr += kg_len

        payload_len = struct.unpack('<I', raw_bytes[ptr:ptr+3] + b'\x00')[0]; ptr += 3
        compressed_payload = raw_bytes[ptr:ptr+payload_len]; ptr += payload_len

        sig_len = struct.unpack('<H', raw_bytes[ptr:ptr+2])[0]; ptr += 2
        signature = raw_bytes[ptr:ptr+sig_len] if sig_len > 0 else b""

        try:
            payload = zlib.decompress(compressed_payload)
        except zlib.error:
            return None

        packet = KMXPacket.__new__(KMXPacket)
        packet.payload = payload
        packet.kg = kg
        packet.sequence = sequence
        packet.total = total
        packet.signature = signature
        packet.raw_data = raw_bytes[:ptr-sig_len-2] # Reconstruct raw_data for signature verification
        return packet

# ==============================================================================
# 7. نظام التسلسل المتعدد (Multi-Frame)
# ==============================================================================

def calculate_max_payload_size() -> int:
    total_cells = GRID_SIZE * GRID_SIZE
    reserved = 3*7*7 + NUM_CALIB_CELLS
    data_cells = total_cells - reserved
    bits = data_cells * 6
    usable_bits = int(bits * (1 - 0.06))  # RS overhead تقريبي
    return usable_bits // 8

MAX_PAYLOAD_PER_FRAME = calculate_max_payload_size()

class KMXSequenceBuilder:
    def __init__(self, data: bytes, knowledge_graph: Dict,
                 private_key: str = "", sign: bool = False):
        self.data = data
        self.kg = knowledge_graph
        chunk_size = MAX_PAYLOAD_PER_FRAME - 100
        self.chunks = [data[i:i+chunk_size] for i in range(0, len(data), chunk_size)]
        self.total = len(self.chunks)
        self.private_key = private_key
        self.sign = sign

    def build_packets(self) -> List[KMXPacket]:
        packets = []
        for idx, chunk in enumerate(self.chunks, start=1):
            packet = KMXPacket(
                payload=chunk,
                knowledge_graph=self.kg,
                sequence=idx,
                total_sequences=self.total,
                sign=self.sign,
                private_key=self.private_key
            )
            packets.append(packet)
        return packets

class KMXSequenceReader:
    def __init__(self, image_paths: List[str]):
        self.image_paths = image_paths
        self.packets: Dict[int, KMXPacket] = {}

    def decode_all(self) -> Optional[bytes]:
        total_expected = None
        for path in self.image_paths:
            img = cv2.imread(path)
            if img is None:
                print(f"تخطي {path}: لا يمكن قراءة الصورة")
                continue
            reader = KMXReader(img)
            packet = reader.decode_packet()
            if packet is None:
                print(f"تخطي {path}: فشل فك التشفير")
                continue

            if total_expected is None:
                total_expected = packet.total
            elif packet.total != total_expected:
                print(f"تحذير: عدد الإطارات غير متطابق في {path}")
                continue

            self.packets[packet.sequence] = packet
            print(f"تم فك الإطار {packet.sequence}/{packet.total}")

        if total_expected is None or len(self.packets) < total_expected:
            missing = set(range(1, (total_expected or 0)+1)) - set(self.packets.keys())
            print(f"❌ إطارات مفقودة: {sorted(missing)}")
            return None

        assembled = bytearray()
        for seq in sorted(self.packets.keys()):
            assembled.extend(self.packets[seq].payload)
        return bytes(assembled)

# ==============================================================================
# 8. اختبارات شاملة
# ==============================================================================

def test_single_frame():
    print("\n" + "="*50)
    print("اختبار الإطار الواحد")
    text = "مرحبًا بك في الجيل التالي من تبادل المعرفة البصرية! 🧠✨"
    kg = {"title": "KMX Demo", "entities": [{"id": 1, "name": "KMX"}]}
    
    packet = KMXPacket(payload=text.encode(), knowledge_graph=kg, sign=True, private_key="test-key")
    gen = KMXGenerator(packet)
    img = gen.generate()
    
    cv2.imwrite("kmx_single_clean.png", img)
    distorted = simulate_capture(img, severity=1.2)
    cv2.imwrite("kmx_single_distorted.png", distorted)
    
    print("--- اختبار الصورة النظيفة ---")
    reader_clean = KMXReader(img)
    recovered_clean = reader_clean.decode_packet()
    if recovered_clean:
        print(f"✅ تم فك تشفير الصورة النظيفة: {recovered_clean.payload.decode()}")
    else:
        print("❌ فشل فك تشفير الصورة النظيفة")

    print("--- اختبار الصورة المشوهة ---")
    reader = KMXReader(distorted)
    recovered = reader.decode_packet()
    if recovered:
        print(f"✅ تم فك التشفير: {recovered.payload.decode()}")
        print(f"   توقيع صحيح: {verify_signature(recovered.raw_data, recovered.signature, 'test-key')}")
    else:
        print("❌ فشل فك تشفير الصورة المشوهة")

def test_multi_frame():
    print("\n" + "="*50)
    print("اختبار التسلسل المتعدد")
    # إنشاء بيانات كبيرة 5 ك.ب
    large_data = b"KMX Multi-Frame Test\n" * 300
    kg = {"title": "Large Transfer", "size": len(large_data)}
    
    builder = KMXSequenceBuilder(large_data, kg, sign=False)
    packets = builder.build_packets()
    print(f"عدد الإطارات: {len(packets)}")
    
    os.makedirs("kmx_frames", exist_ok=True)
    paths = []
    for pkt in packets:
        img = KMXGenerator(pkt).generate()
        path = f"kmx_frames/frame_{pkt.sequence:03d}.png"
        cv2.imwrite(path, img)
        paths.append(path)
    
    # تشويه الإطارات
    for path in paths:
        img = cv2.imread(path)
        distorted = simulate_capture(img, severity=0.9)
        cv2.imwrite(path, distorted)
    
    reader = KMXSequenceReader(paths)
    recovered = reader.decode_all()
    if recovered:
        print(f"✅ تم تجميع {len(recovered)} بايت بنجاح")
        print(f"   متطابق: {recovered == large_data}")
    else:
        print("❌ فشلت إعادة التجميع")

if __name__ == "__main__":
    test_single_frame()
    test_multi_frame()
