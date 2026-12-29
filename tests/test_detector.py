import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import packer_detector  # noqa: E402


class FakeSection:
    def __init__(self, name, data=None, characteristics=0x60000020,
                 virtual_address=0x1000, virtual_size=None, raw_size=None):
        self.Name = name if isinstance(name, bytes) else name.encode('utf-8')
        self._data = bytes(data) if data is not None else b'\x00' * 64
        self.Characteristics = characteristics
        self.VirtualAddress = virtual_address
        self.Misc_VirtualSize = len(self._data) if virtual_size is None else virtual_size
        self.SizeOfRawData = len(self._data) if raw_size is None else raw_size

    def get_data(self):
        return self._data


class FakeOptionalHeader:
    def __init__(self, entry_point):
        self.AddressOfEntryPoint = entry_point


class FakePE:
    def __init__(self, sections, entry_point=0x1000):
        self.sections = sections
        self.OPTIONAL_HEADER = FakeOptionalHeader(entry_point)


def detector_for(sections, entry_point=0x1000):
    detector = packer_detector.PackerDetector('synthetic.exe')
    detector.pe = FakePE(sections, entry_point)
    return detector


class HeuristicTests(unittest.TestCase):
    def test_section_matching_is_exact_and_case_insensitive(self):
        detector = detector_for([FakeSection('upx1')])
        result = detector.detect_by_section_name()
        self.assertTrue(result['is_packed'])
        self.assertEqual(result['detected_packers'], ['UPX'])
        self.assertEqual(result['confidence'], 'HIGH')

        detector = detector_for([FakeSection('NOTUPX')])
        result = detector.detect_by_section_name()
        self.assertFalse(result['is_packed'])
        self.assertEqual(result['detected_packers'], [])
        self.assertEqual(result['confidence'], 'NONE')

    def test_generic_data_section_is_not_a_yoda_signature(self):
        detector = detector_for([FakeSection('.data', characteristics=0x40000040)])
        result = detector.detect_by_section_name()
        self.assertFalse(result['is_packed'])
        self.assertIsNone(result['packer_name'])

    def test_entropy_of_uniform_bytes_is_eight(self):
        self.assertAlmostEqual(
            packer_detector.PackerDetector.calculate_entropy(bytes(range(256))),
            8.0,
            places=10,
        )
        self.assertEqual(packer_detector.PackerDetector.calculate_entropy(b''), 0.0)
        self.assertEqual(packer_detector.PackerDetector.calculate_entropy(b'A' * 100), 0.0)

    def test_entropy_only_triggers_on_sections_above_threshold(self):
        high_data = bytes(range(256))
        detector = detector_for([FakeSection('data', data=high_data)])
        result = detector.detect_by_entropy(7.5)
        self.assertTrue(result['is_packed'])
        self.assertEqual(result['high_entropy_sections'], ['data'])
        self.assertEqual(result['confidence'], 'HIGH')

        # 两个熵为 7 的 section 平均值为 7（大于旧的 6.5 隐藏阈值），
        # 但都低于 7.5；不应因为平均值而被标记为高熵。
        medium_entropy = bytes(index % 128 for index in range(4096))
        detector = detector_for([
            FakeSection('a', data=medium_entropy),
            FakeSection('b', data=medium_entropy),
        ])
        result = detector.detect_by_entropy(7.5)
        self.assertFalse(result['is_packed'])
        self.assertEqual(result['high_entropy_sections'], [])
        self.assertEqual(result['confidence'], 'NONE')
        self.assertGreater(result['average_entropy'], 6.5)

    def test_entry_point_in_common_code_section_is_not_flagged(self):
        detector = detector_for([FakeSection('.text', virtual_size=0x100)])
        result = detector.detect_by_entrypoint()
        self.assertFalse(result['is_packed'])
        self.assertTrue(result['is_standard_section'])
        self.assertEqual(result['confidence'], 'NONE')

    def test_entry_point_in_uncommon_section_is_flagged(self):
        detector = detector_for([FakeSection('.upx1', virtual_size=0x100)])
        result = detector.detect_by_entrypoint()
        self.assertTrue(result['is_packed'])
        self.assertFalse(result['is_standard_section'])
        self.assertEqual(result['confidence'], 'HIGH')

    def test_unmapped_entry_point_is_low_confidence(self):
        detector = detector_for([FakeSection('.text', virtual_size=0x100)], entry_point=0x9000)
        result = detector.detect_by_entrypoint()
        self.assertTrue(result['is_packed'])
        self.assertEqual(result['confidence'], 'LOW')
        self.assertIsNone(result['entry_section'])

    def test_section_anomaly_only_flags_uncommon_executable_names(self):
        detector = detector_for([FakeSection('.data', characteristics=0x40000040)])
        self.assertFalse(detector.detect_by_section_anomalies()['is_packed'])

        detector = detector_for([FakeSection('.packed')])
        result = detector.detect_by_section_anomalies()
        self.assertTrue(result['is_packed'])
        self.assertEqual(result['confidence'], 'MEDIUM')

    def test_run_all_resets_previous_results(self):
        sections = [FakeSection('UPX1', data=bytes(range(256)), virtual_size=256)]
        detector = detector_for(sections)
        fake_pe = detector.pe

        def load_fake_pe():
            detector.pe = fake_pe
            return True

        detector.load_pe = load_fake_pe

        first = detector.run_all_detections()
        self.assertEqual(first['final_status'], 'PACKED')
        self.assertEqual(first['packed_votes'], 5)
        self.assertEqual(len(detector.results), 5)

        second = detector.run_all_detections()
        self.assertEqual(second['final_status'], 'PACKED')
        self.assertEqual(second['total_methods'], 5)
        self.assertEqual(len(detector.results), 5)

    def test_no_hits_is_not_reported_as_proven_unpacked(self):
        sections = [FakeSection('.text', data=b'\x00' * 64, virtual_size=64)]
        sections.append(FakeSection('.data', data=b'\x00' * 64,
                                    characteristics=0x40000040, virtual_address=0x1100))
        # 给足导入函数数，避免导入规则命中。
        fake_imports = [type('Entry', (), {'imports': [object()] * 10})()]
        detector = detector_for(sections)
        detector.pe.DIRECTORY_ENTRY_IMPORT = fake_imports
        detector.load_pe = lambda: True

        result = detector.run_all_detections()
        self.assertEqual(result['packed_votes'], 0)
        self.assertEqual(result['final_status'], 'NO_INDICATORS')
        self.assertEqual(result['overall_confidence'], 'LOW')

    def test_expand_input_files_expands_wildcard(self):
        files = packer_detector.expand_input_files([str(ROOT / 'README.m*')])
        self.assertEqual([Path(item).name for item in files], ['README.md'])


if __name__ == '__main__':
    unittest.main()
