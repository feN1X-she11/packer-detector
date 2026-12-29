#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
壳代码检测演示程序
展示如何使用检测工具
"""

import os
import glob
import subprocess
import sys
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


def run_project_script(script_name, *arguments, capture=True):
    """Run a sibling script with paths and UTF-8 output independent of the caller's CWD."""
    env = os.environ.copy()
    env['PYTHONIOENCODING'] = 'utf-8'
    command = [sys.executable, '-B', str(BASE_DIR / script_name), *map(str, arguments)]
    return subprocess.run(
        command,
        cwd=str(BASE_DIR),
        capture_output=capture,
        text=True,
        encoding='utf-8',
        errors='replace',
        env=env,
    )


def print_banner():
    """打印横幅"""
    banner = """
╔═══════════════════════════════════════════════════════════════╗
║                     壳代码检测演示程序                          ║
║                  Packer Detector Demo                          ║
╚═══════════════════════════════════════════════════════════════╝
    """
    print(banner)


def print_menu():
    """打印菜单"""
    menu = """
请选择演示功能:

  1. 单文件检测 (基础版)
  2. 批量检测 (基础版)
  3. 单文件检测 (机器学习版)
  4. 训练机器学习模型
  5. 查看支持的壳类型
  6. 查看检测原理说明
  0. 退出

请输入选项 (0-6): """
    return input(menu).strip()


def demo_single_file():
    """演示单文件检测"""
    print("\n" + "="*60)
    print("单文件检测演示")
    print("="*60)

    filepath = input("\n请输入要检测的PE文件路径: ").strip().strip('"')

    if not os.path.exists(filepath):
        print(f"\n❌ 文件不存在: {filepath}")
        return

    print("\n正在检测...\n")

    filepath = str(Path(filepath).expanduser().resolve())
    result = run_project_script('packer_detector.py', filepath, '-v')

    print(result.stdout)

    if result.stderr:
        print(result.stderr, file=sys.stderr)


def demo_batch_detection():
    """演示批量检测"""
    print("\n" + "="*60)
    print("批量检测演示")
    print("="*60)

    pattern = input("\n请输入文件匹配模式 (如: *.exe 或 Downloads/*.exe): ").strip()

    if not pattern:
        pattern = "*.exe"

    print(f"\n正在检测匹配 '{pattern}' 的文件...\n")

    files = [str(Path(item).resolve()) for item in glob.glob(pattern)]

    if not files:
        print(f"❌ 未找到匹配 '{pattern}' 的文件")
        return

    result = run_project_script('packer_detector.py', *files, '-b')

    print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)


def demo_ml_predict():
    """演示机器学习预测"""
    print("\n" + "="*60)
    print("机器学习预测演示")
    print("="*60)

    filepath = input("\n请输入要检测的PE文件路径: ").strip().strip('"')

    if not os.path.exists(filepath):
        print(f"\n❌ 文件不存在: {filepath}")
        return

    print("\n正在检测...\n")

    # 检查模型是否存在
    if not (BASE_DIR / 'ml_packer_model.pkl').is_file():
        print("⚠️  机器学习模型不存在，请先使用选项4训练模型")
        return

    filepath = str(Path(filepath).expanduser().resolve())
    result = run_project_script('ml_packer_detector.py', 'predict', filepath)

    print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)


def demo_ml_train():
    """演示机器学习训练"""
    print("\n" + "="*60)
    print("机器学习模型训练演示")
    print("="*60)
    print("\n注意: 训练需要准备加壳和未加壳的样本数据集")
    print("      加壳样本目录: 包含已加壳的exe文件")
    print("      未加壳样本目录: 包含正常未加壳的exe文件")

    packed_dir = input("\n请输入加壳样本目录路径: ").strip().strip('"')
    unpacked_dir = input("请输入未加壳样本目录路径: ").strip().strip('"')
    output_file = input("请输入输出模型文件名 (默认: ml_packer_model.pkl): ").strip()

    if not output_file:
        output_file = "ml_packer_model.pkl"

    if not os.path.exists(packed_dir):
        print(f"\n❌ 加壳样本目录不存在: {packed_dir}")
        return

    if not os.path.exists(unpacked_dir):
        print(f"\n❌ 未加壳样本目录不存在: {unpacked_dir}")
        return

    print("\n开始训练...\n")

    packed_dir = str(Path(packed_dir).expanduser().resolve())
    unpacked_dir = str(Path(unpacked_dir).expanduser().resolve())
    run_project_script(
        'ml_packer_detector.py', 'train',
        '--packed', packed_dir, '--unpacked', unpacked_dir,
        '--output', output_file,
        capture=False,
    )


def show_supported_packers():
    """显示内置的 section 名称特征"""
    print("\n" + "="*60)
    print("支持的壳类型")
    print("="*60)

    packers = {
        'UPX': '最流行的开源加壳软件',
        'ASPack': '高级可执行文件压缩器',
        'PECompact': 'PE文件压缩器',
        'Armadillo': '软件保护系统',
        'Themida': '强大的软件保护',
        'VMProtect': '虚拟化保护',
        'ENIGMA': 'Enigma保护器',
        'MPRESS': '高性能压缩器',
        'FSG': '加壳工具',
        'MEW': '加壳工具',
        'NsPack': '加壳工具',
        'PESpin': '加壳工具',
        'Yoda': '加壳工具',
        'Petite': '加壳工具',
        'WinUpack': '加壳工具',
    }

    for packer, description in packers.items():
        print(f"  {packer:15s} - {description}")

    print("\n注: 这里列出的是内置的 section 名称特征，只做精确名称匹配；")
    print("    命中不代表一定是该壳，未命中也不代表一定没加壳。")


def show_detection_principles():
    """显示检测原理"""
    print("\n" + "="*60)
    print("检测原理说明")
    print("="*60)

    principles = """
1. Section名称检测
   ├─ 原理: 一些壳会使用有辨识度的 section 名称
   ├─ 例如: UPX壳使用UPX0、UPX1、UPX2等section
   └─ 限制: 名称可以随意修改，普通程序也可能使用类似名称

2. 导入表分析
   ├─ 原理: 加壳后原始导入表可能被压缩或隐藏，导入函数可能很少
   ├─ 原因: 真实代码被加密/压缩，只加载壳需要的函数
   └─ 限制: 正常的小程序、.NET 程序等也可能只有少量导入

3. 入口点检测
   ├─ 原理: 入口点可能位于壳的自解密/自解压代码段
   ├─ 正常程序: 入口点通常在.text或.code段
   └─ 限制: 自定义入口点不一定代表加壳

4. 熵值分析
   ├─ 原理: 加密/压缩数据的熵值接近8
   └─ 限制: 压缩资源、加密数据等也会产生高熵 section

5. Section异常检测
   ├─ 原理: 查找名称不常见但带可执行/代码标志的 section
   └─ 限制: 特殊编译器、插件等可能产生类似的 section

综合判定:
  ├─ 多种方法投票
  ├─ 至少3个方法命中，或至少2个高置信度方法命中 → PACKED
  ├─ 2个方法命中 → LIKELY_PACKED
  ├─ 1个方法命中 → SUSPICIOUS
  └─ 0个方法命中 → NO_INDICATORS（表示没有命中规则，不等于证明未加壳）

提示: 本工具是学习用途的启发式初筛工具，不是确定性的加壳判定或安全结论。
    """

    print(principles)


def main():
    """主函数"""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            try:
                stream.reconfigure(encoding='utf-8', errors='replace')
            except (OSError, ValueError):
                pass
    print_banner()

    while True:
        choice = print_menu()

        if choice == '1':
            demo_single_file()
        elif choice == '2':
            demo_batch_detection()
        elif choice == '3':
            demo_ml_predict()
        elif choice == '4':
            demo_ml_train()
        elif choice == '5':
            show_supported_packers()
        elif choice == '6':
            show_detection_principles()
        elif choice == '0':
            print("\n感谢使用壳代码检测演示程序！")
            break
        else:
            print("\n❌ 无效选项，请重新选择")

        input("\n按Enter键继续...")


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n程序已退出")
    except Exception as e:
        print(f"\n❌ 错误: {e}")
        sys.exit(1)
