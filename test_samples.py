#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
手动冒烟脚本：在本机随意找一些 PE 文件跑一遍检测器。

注意：这不是准确率评测。脚本不知道样本的真实标签，系统文件也不一定
“未加壳”；它只用于确认命令行能正常处理真实文件、输出各方法的明细。
"""

import os
import sys
import subprocess
from pathlib import Path


def find_test_samples(directory: str = ".") -> list:
    """在指定目录查找可执行文件"""
    exe_files = []

    for root, dirs, files in os.walk(directory):
        # 跳过某些系统目录
        dirs[:] = [d for d in dirs if d not in [
            'System32', 'Windows', '$Recycle.Bin', 'node_modules',
            '.git', '__pycache__', 'venv', 'env'
        ]]

        for file in files:
            if file.endswith(('.exe', '.dll', '.sys')):
                full_path = os.path.join(root, file)
                exe_files.append(full_path)

    return exe_files


def test_with_samples(detector_path: str, samples: list, max_samples: int = 10):
    """使用样本文件测试检测器"""
    print(f"\n找到 {len(samples)} 个可执行文件")
    print(f"将测试前 {min(max_samples, len(samples))} 个文件\n")

    samples_to_test = samples[:max_samples]

    for i, sample in enumerate(samples_to_test, 1):
        file_size = os.path.getsize(sample) / 1024  # KB
        print(f"\n[{i}/{len(samples_to_test)}] 测试: {Path(sample).name}")
        print(f"路径: {sample}")
        print(f"大小: {file_size:.2f} KB")
        print("-" * 60)

        # 运行检测
        try:
            result = subprocess.run(
                [sys.executable, '-B', detector_path, sample, '-v'],
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=10
            )

            print(result.stdout)
            if result.stderr:
                print("错误:", result.stderr)

        except subprocess.TimeoutExpired:
            print("⚠️  检测超时")
        except Exception as e:
            print(f"❌ 错误: {e}")

        print()


def main():
    import argparse

    parser = argparse.ArgumentParser(description='壳检测程序测试工具')
    parser.add_argument('-d', '--directory', default='.',
                       help='要搜索的目录（默认: 当前目录）')
    parser.add_argument('-n', '--max-samples', type=int, default=10,
                       help='最大测试样本数（默认: 10）')
    parser.add_argument('-p', '--pattern', help='文件匹配模式（如: Downloads/*.exe）')

    args = parser.parse_args()

    detector_path = str(Path(__file__).resolve().parent / 'packer_detector.py')

    if not os.path.exists(detector_path):
        print(f"❌ 找不到检测器: {detector_path}")
        return 1

    print("="*60)
    print("壳代码检测程序 - 手动冒烟测试（不是准确率评测）")
    print("="*60)

    if args.pattern:
        import glob
        samples = glob.glob(args.pattern)
    else:
        samples = find_test_samples(args.directory)

    if not samples:
        print("❌ 未找到可执行文件")
        return 1

    print("提示: 本脚本只检查命令能否运行，不判断检测结论是否正确。\n")
    selected = samples[:args.max_samples]
    resolved = [str(Path(item).resolve()) for item in selected]
    test_with_samples(detector_path, resolved, args.max_samples)

    return 0


if __name__ == '__main__':
    sys.exit(main())
