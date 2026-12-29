#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PE 文件加壳特征启发式检测器。

本工具只解析 PE 文件结构，不会运行被检测程序。结果为启发式提示，
不是“是否加壳”的确定性结论，也不能替代杀毒引擎、沙箱或人工分析。
"""

import argparse
import glob
import math
import os
import sys
from collections import Counter
from typing import Dict, List, Optional, Sequence

try:
    import pefile
except ImportError:
    print("请先安装 pefile 库: pip install pefile", file=sys.stderr)
    sys.exit(1)


# 已知壳常用的 section 名称。这里只做完整名称匹配（忽略大小写），
# 不做子串匹配，避免把普通 section 名称误判为加壳特征。
# 注意：section 名称可以被随意改名，匹配到只能说明“有该壳的命名特征”。
PACKER_SECTIONS = {
    'UPX': ['UPX0', 'UPX1', 'UPX2', 'UPX3'],
    'ASPack': ['.aspack', '.adata'],
    'PECompact': ['PEC2', 'PECompact2'],
    'Armadillo': ['.adata', '.aspack', '.charmve'],
    'Themida': ['.themida', '.winlice'],
    'VMProtect': ['.vmp0', '.vmp1', '.vmp2'],
    'ENIGMA': ['.enigma1', '.enigma2', '.enigma3'],
    'MPRESS': ['.mpress', '.mpress1', '.mpress2'],
    'Petite': ['.petite'],
    'WinUpack': ['.winpack'],
    'FSG': ['FSG', '.fsg'],
    'MEW': ['MEW'],
    'NsPack': ['.nsp0', '.nsp1', '.nsp2'],
    'PESpin': ['PESpin'],
    'Yoda': ['.y0da', '.yoda'],
    'DAzR': ['DAzR'],
    'krypton': ['krypton'],
    'MoleBox': ['.mbox'],
    'Exe32Pack': ['.ex32pack'],
    'tElock': ['.tElock'],
    'tEblock': ['.teblock'],
}

_PACKER_SECTION_NAMES = {
    packer: {name.casefold() for name in names}
    for packer, names in PACKER_SECTIONS.items()
}

# 常见的代码 section 名称。只用于粗粒度启发式判断，不能覆盖所有编译器。
STANDARD_CODE_SECTIONS = {'.text', '.code', 'code', 'text'}


def configure_stdio() -> None:
    """尽量让重定向到管道的控制台输出使用 UTF-8，避免中文乱码。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding='utf-8', errors='replace')
        except (AttributeError, OSError, ValueError):
            pass


def _section_name(section) -> str:
    """把 PE section 的 8 字节名称转换为适合展示的字符串。"""
    raw = section.Name
    if isinstance(raw, bytes):
        return raw.split(b'\x00', 1)[0].decode('utf-8', errors='replace')
    return str(raw).rstrip('\x00')


def expand_input_files(patterns: Sequence[str]) -> List[str]:
    """展开命令行中的文件路径和通配符，并去重。

    Windows 的 PowerShell/cmd 不一定会展开 ``*.exe``，因此这里使用
    ``glob`` 做一次补充展开。只返回普通文件，不返回目录。
    """
    files: List[str] = []
    seen = set()

    for pattern in patterns:
        if os.path.isfile(pattern):
            matches = [pattern]
        elif any(char in pattern for char in '*?['):
            matches = glob.glob(pattern)
        else:
            matches = []

        if not matches:
            print(f"警告: 未找到文件: {pattern}", file=sys.stderr)
            continue

        for path in matches:
            if not os.path.isfile(path):
                continue
            key = os.path.normcase(os.path.abspath(path))
            if key in seen:
                continue
            seen.add(key)
            files.append(path)

    return files


class PackerDetector:
    """对一个 PE 文件运行多种启发式检测。"""

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.pe = None
        self.results: List[Dict] = []

    def load_pe(self) -> bool:
        """使用 pefile 解析文件；解析失败时返回 False。"""
        try:
            self.pe = pefile.PE(self.filepath)
            return True
        except Exception as exc:  # pefile 对损坏文件可能抛出多种异常
            print(f"无法加载 PE 文件 {self.filepath}: {exc}", file=sys.stderr)
            return False

    def detect_by_section_name(self) -> Optional[Dict]:
        """方法 1：检查 section 名称是否命中已知壳的命名特征。"""
        if not self.pe:
            return None

        detected_packers: List[str] = []
        section_names: List[str] = []

        for section in self.pe.sections:
            name = _section_name(section)
            section_names.append(name)
            folded_name = name.casefold()

            for packer_name, signatures in _PACKER_SECTION_NAMES.items():
                if folded_name in signatures and packer_name not in detected_packers:
                    detected_packers.append(packer_name)

        is_packed = bool(detected_packers)
        result = {
            'method': 'Section名称检测',
            'is_packed': is_packed,
            'packer_name': detected_packers[0] if detected_packers else None,
            'detected_packers': detected_packers,
            'section_names': section_names,
            'confidence': 'HIGH' if is_packed else 'NONE',
            'reason': (
                f'命中已知壳 section 名称: {", ".join(detected_packers)}'
                if is_packed else '未命中已知壳 section 名称特征'
            ),
        }

        self.results.append(result)
        return result

    def detect_by_imports(self, threshold: int = 5) -> Optional[Dict]:
        """方法 2：导入函数很少时给出弱信号（也可能出现在正常小程序中）。"""
        if not self.pe:
            return None

        import_count = 0
        dll_count = 0

        if hasattr(self.pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
                dll_count += 1
                imports = getattr(entry, 'imports', None)
                if imports is not None:
                    import_count += len(imports)

        is_packed = import_count < threshold
        result = {
            'method': '导入表分析',
            'is_packed': is_packed,
            'import_count': import_count,
            'dll_count': dll_count,
            'threshold': threshold,
            'confidence': 'MEDIUM' if is_packed else 'NONE',
            'reason': (
                f'导入函数数量少于阈值 ({import_count} < {threshold})'
                if is_packed
                else f'导入函数数量未低于阈值 ({import_count} >= {threshold})'
            ),
        }

        self.results.append(result)
        return result

    def detect_by_entrypoint(self) -> Optional[Dict]:
        """方法 3：检查入口点是否位于名称不常见的 section。"""
        if not self.pe:
            return None

        entry_point = int(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        section_name = None
        is_standard_section = False

        for section in self.pe.sections:
            start = int(section.VirtualAddress)
            span = max(int(getattr(section, 'Misc_VirtualSize', 0)),
                       int(getattr(section, 'SizeOfRawData', 0)))
            if start <= entry_point < start + span:
                section_name = _section_name(section)
                break

        if section_name is None:
            is_packed = True
            confidence = 'LOW'
            reason = f'无法将入口点 {hex(entry_point)} 映射到任何 section'
        else:
            is_standard_section = section_name.casefold() in STANDARD_CODE_SECTIONS
            is_packed = not is_standard_section
            confidence = 'HIGH' if is_packed else 'NONE'
            reason = (
                f'入口点位于非标准代码 section: {section_name}'
                if is_packed
                else f'入口点位于常见代码 section: {section_name}'
            )

        result = {
            'method': '入口点检测',
            'is_packed': is_packed,
            'entry_point': hex(entry_point),
            'entry_section': section_name,
            'is_standard_section': is_standard_section,
            'confidence': confidence,
            'reason': reason,
        }

        self.results.append(result)
        return result

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """计算数据的字节香农熵，范围为 0 到 8。"""
        if not data:
            return 0.0

        counter = Counter(data)
        length = len(data)
        entropy = 0.0
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        return entropy

    def detect_by_entropy(self, threshold: float = 7.5) -> Optional[Dict]:
        """方法 4：检查是否存在高熵 section。

        高熵也可能来自资源压缩、加密资源或正常压缩数据，不能单独证明加壳。
        """
        if not self.pe:
            return None

        section_entropies: List[Dict] = []
        high_entropy_sections: List[str] = []

        for section in self.pe.sections:
            try:
                section_data = section.get_data()
                entropy = self.calculate_entropy(section_data)
            except Exception:
                continue

            name = _section_name(section)
            section_entropies.append({'name': name, 'entropy': entropy})
            if entropy > threshold:
                high_entropy_sections.append(name)

        is_packed = bool(high_entropy_sections)
        average_entropy = (
            sum(item['entropy'] for item in section_entropies) / len(section_entropies)
            if section_entropies else 0.0
        )

        result = {
            'method': '熵值分析',
            'is_packed': is_packed,
            'section_entropies': section_entropies,
            'high_entropy_sections': high_entropy_sections,
            'average_entropy': round(average_entropy, 3),
            'threshold': threshold,
            'confidence': 'HIGH' if is_packed else 'NONE',
            'reason': (
                f'发现熵值高于 {threshold} 的 section: {high_entropy_sections}'
                if is_packed
                else f'没有 section 的熵值高于 {threshold}'
            ),
        }

        self.results.append(result)
        return result

    def detect_by_section_anomalies(self) -> Optional[Dict]:
        """方法 5：查找名称不常见但带可执行/代码标志的 section。"""
        if not self.pe:
            return None

        anomalies = []
        for section in self.pe.sections:
            name = _section_name(section)
            characteristics = int(getattr(section, 'Characteristics', 0))
            is_executable = bool(characteristics & 0x20000000)
            is_code = bool(characteristics & 0x00000020)

            if (is_executable or is_code) and name.casefold() not in STANDARD_CODE_SECTIONS:
                anomalies.append({
                    'section': name,
                    'reason': '可执行代码位于名称不常见的 section',
                })

        is_packed = bool(anomalies)
        result = {
            'method': 'Section异常检测',
            'is_packed': is_packed,
            'anomalies': anomalies,
            'confidence': 'MEDIUM' if is_packed else 'NONE',
            'reason': (
                f'发现 {len(anomalies)} 个名称不常见的代码 section'
                if is_packed else '未发现名称不常见的可执行代码 section'
            ),
        }

        self.results.append(result)
        return result

    def run_all_detections(self, import_threshold: int = 5,
                           entropy_threshold: float = 7.5) -> Dict:
        """运行全部检测并返回汇总结果。"""
        self.results = []
        self.pe = None

        if not self.load_pe():
            return {'file': self.filepath, 'error': '无法加载 PE 文件'}

        self.detect_by_section_name()
        self.detect_by_imports(import_threshold)
        self.detect_by_entrypoint()
        self.detect_by_entropy(entropy_threshold)
        self.detect_by_section_anomalies()

        packed_votes = sum(1 for result in self.results if result['is_packed'])
        total_methods = len(self.results)
        high_confidence = sum(
            1 for result in self.results
            if result['is_packed'] and result.get('confidence') == 'HIGH'
        )

        if packed_votes >= 3 or high_confidence >= 2:
            final_status = 'PACKED'
            overall_confidence = 'HIGH'
        elif packed_votes >= 2:
            final_status = 'LIKELY_PACKED'
            overall_confidence = 'MEDIUM'
        elif packed_votes == 1:
            final_status = 'SUSPICIOUS'
            overall_confidence = 'LOW'
        else:
            # “没有命中任何启发式规则”并不等于已经证明未加壳。
            final_status = 'NO_INDICATORS'
            overall_confidence = 'LOW'

        detected_packer = None
        for result in self.results:
            if result.get('packer_name'):
                detected_packer = result['packer_name']
                break

        return {
            'file': self.filepath,
            'final_status': final_status,
            'overall_confidence': overall_confidence,
            'detected_packer': detected_packer,
            'packed_votes': packed_votes,
            'total_methods': total_methods,
            'detection_results': self.results,
        }


def print_results(detection_result: Dict, verbose: bool = False) -> None:
    """格式化输出单文件检测结果。"""
    print('\n' + '=' * 70)
    print(f"文件: {detection_result.get('file')}")
    print(f"检测结果: {detection_result.get('final_status')}")
    print(f"综合置信度: {detection_result.get('overall_confidence')}")

    if detection_result.get('detected_packer'):
        print(f"检测到的壳特征: {detection_result['detected_packer']}")

    print(
        f"检测方法统计: {detection_result.get('packed_votes')}/"
        f"{detection_result.get('total_methods')} 方法命中加壳特征"
    )
    print('=' * 70)

    if not verbose:
        return

    print('\n详细检测结果:')
    print('-' * 70)
    for result in detection_result.get('detection_results', []):
        print(f"\n【{result['method']}】")
        print(f"  命中: {'是' if result['is_packed'] else '否'}")
        print(f"  置信度: {result['confidence']}")
        print(f"  原因: {result.get('reason', '')}")

        if 'import_count' in result:
            print(f"  导入函数数: {result['import_count']}")
            print(f"  导入DLL数: {result['dll_count']}")

        if 'entry_section' in result:
            print(f"  入口点: {result['entry_point']}")
            print(f"  所在Section: {result['entry_section']}")

        if 'section_entropies' in result:
            print(f"  平均熵值: {result['average_entropy']}")
            for item in result['section_entropies']:
                print(f"    {item['name']}: {item['entropy']:.3f}")
            if result['high_entropy_sections']:
                print(f"  高熵Section: {', '.join(result['high_entropy_sections'])}")

        if result.get('anomalies'):
            for anomaly in result['anomalies']:
                print(f"  异常Section: {anomaly['section']} ({anomaly['reason']})")

        if result.get('detected_packers'):
            print(f"  检测到的壳: {', '.join(result['detected_packers'])}")
            print(f"  Section列表: {', '.join(result['section_names'])}")


def batch_detect(file_list: List[str], verbose: bool = False,
                 import_threshold: int = 5,
                 entropy_threshold: float = 7.5) -> List[Dict]:
    """批量检测多个文件；单个文件失败不会中断整批任务。"""
    results: List[Dict] = []
    print(f"\n开始批量检测 {len(file_list)} 个文件...")

    for filepath in file_list:
        if not os.path.isfile(filepath):
            print(f"文件不存在或不是普通文件: {filepath}", file=sys.stderr)
            continue

        detector = PackerDetector(filepath)
        result = detector.run_all_detections(
            import_threshold=import_threshold,
            entropy_threshold=entropy_threshold,
        )
        results.append(result)

        if 'error' in result:
            print(f"[ERROR] {os.path.basename(filepath)} -> {result['error']}")
            continue

        print(
            f"{os.path.basename(filepath):30s} -> "
            f"{result['final_status']:15s} [{result['overall_confidence']}]"
        )
        if verbose:
            print_results(result, verbose=True)

    valid_results = [result for result in results if 'error' not in result]
    print('\n' + '=' * 70)
    print('批量检测统计:')
    print(f"  成功解析: {len(valid_results)}")
    print(f"  解析失败: {len(results) - len(valid_results)}")
    print('  PACKED: ' + str(sum(1 for r in valid_results if r['final_status'] == 'PACKED')))
    print('  LIKELY_PACKED: ' + str(sum(1 for r in valid_results if r['final_status'] == 'LIKELY_PACKED')))
    print('  SUSPICIOUS: ' + str(sum(1 for r in valid_results if r['final_status'] == 'SUSPICIOUS')))
    print('  NO_INDICATORS: ' + str(sum(1 for r in valid_results if r['final_status'] == 'NO_INDICATORS')))
    print('=' * 70 + '\n')

    return results


def main() -> int:
    configure_stdio()
    parser = argparse.ArgumentParser(
        description='PE 文件加壳特征启发式检测工具（只解析，不执行样本）',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例用法:
  %(prog)s program.exe
  %(prog)s program.exe -v
  %(prog)s *.exe -b
  %(prog)s program.exe --imports-threshold 3 --entropy-threshold 7.0
        """,
    )
    parser.add_argument('files', nargs='+', help='要检测的 PE 文件路径或通配符')
    parser.add_argument('-b', '--batch', action='store_true', help='批量检测模式')
    parser.add_argument('-v', '--verbose', action='store_true', help='显示每种方法的详细结果')
    parser.add_argument('--imports-threshold', type=int, default=5,
                        help='导入函数数低于该值时记为命中 (默认: 5)')
    parser.add_argument('--entropy-threshold', type=float, default=7.5,
                        help='section 熵值高于该值时记为命中 (默认: 7.5)')

    args = parser.parse_args()
    file_list = expand_input_files(args.files)
    if not file_list:
        print('没有找到可检测的文件', file=sys.stderr)
        return 1

    if len(file_list) == 1 and not args.batch:
        detector = PackerDetector(file_list[0])
        result = detector.run_all_detections(
            import_threshold=args.imports_threshold,
            entropy_threshold=args.entropy_threshold,
        )
        if 'error' in result:
            print(f"检测失败: {result['error']}", file=sys.stderr)
            return 1
        print_results(result, verbose=args.verbose)
        return 0

    results = batch_detect(
        file_list,
        verbose=args.verbose,
        import_threshold=args.imports_threshold,
        entropy_threshold=args.entropy_threshold,
    )
    return 0 if any('error' not in result for result in results) else 1


if __name__ == '__main__':
    sys.exit(main())
