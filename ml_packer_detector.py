#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
基于机器学习的壳代码检测器
使用多种特征训练分类器
"""

import os
import sys
import math
import argparse
import pickle
from collections import Counter
from typing import List, Dict, Tuple, Optional

try:
    import pefile
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import train_test_split
    import sklearn.metrics as metrics
except ImportError as e:
    print(f"请安装缺少的库: pip install pefile numpy scikit-learn")
    print(f"缺少: {e}")
    sys.exit(1)

from packer_detector import configure_stdio, expand_input_files


class MLPackerDetector:
    """基于机器学习的壳检测器"""

    def __init__(self):
        self.model = RandomForestClassifier(
            n_estimators=100,
            random_state=42,
            n_jobs=-1
        )
        self.scaler = StandardScaler()
        self.is_trained = False

        # 特征名称（用于调试）
        self.feature_names = [
            'num_sections',
            'num_imports',
            'num_import_dlls',
            'num_exports',
            'entry_point_section_entropy',
            'text_section_entropy',
            'highest_section_entropy',
            'avg_section_entropy',
            'std_section_entropy',
            'num_resources',
            'image_size',
            'header_size',
            'is_entry_in_standard_section',
            'num_executable_sections',
            'num_writable_sections',
            'ratio_code_sections',
            'imports_per_section',
            'has_packer_section_name'
        ]

    def extract_features(self, pe: pefile.PE) -> Optional[np.ndarray]:
        """从PE文件提取特征"""

        try:
            features = []

            # 1. Section数量
            num_sections = len(pe.sections)
            features.append(num_sections)

            # 2. 导入表特征
            num_imports = 0
            num_import_dlls = 0
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    num_import_dlls += 1
                    if hasattr(entry, 'imports'):
                        num_imports += len(entry.imports)

            features.append(num_imports)
            features.append(num_import_dlls)

            # 3. 导出表特征
            num_exports = 0
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                if hasattr(pe.DIRECTORY_ENTRY_EXPORT, 'symbols'):
                    num_exports = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)
            features.append(num_exports)

            # 4. 计算各section的熵值
            section_entropies = []
            text_section_entropy = 0
            entry_section_entropy = 0

            entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint

            for section in pe.sections:
                try:
                    section_data = section.get_data()
                    entropy = self.calculate_entropy(section_data)
                    section_entropies.append(entropy)

                    # 检查是否是.text section
                    try:
                        section_name = section.Name.decode('utf-8').strip('\x00')
                    except:
                        section_name = str(section.Name)

                    if '.text' in section_name or 'CODE' in section_name:
                        text_section_entropy = entropy

                    # 检查入口点所在的section
                    if (section.VirtualAddress <= entry_point <
                        section.VirtualAddress + section.Misc_VirtualSize):
                        entry_section_entropy = entropy

                except:
                    section_entropies.append(0)

            if not section_entropies:
                section_entropies = [0]

            features.append(entry_section_entropy)
            features.append(text_section_entropy)
            features.append(max(section_entropies))
            features.append(np.mean(section_entropies))
            features.append(np.std(section_entropies) if len(section_entropies) > 1 else 0)

            # 5. 资源数量
            num_resources = 0
            if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                if hasattr(pe.DIRECTORY_ENTRY_RESOURCE, 'entries'):
                    num_resources = len(pe.DIRECTORY_ENTRY_RESOURCE.entries)
            features.append(num_resources)

            # 6. 文件大小特征
            features.append(pe.OPTIONAL_HEADER.SizeOfImage)
            features.append(pe.OPTIONAL_HEADER.SizeOfHeaders)

            # 7. 入口点是否在标准section
            is_entry_in_standard = 0
            for section in pe.sections:
                if (section.VirtualAddress <= entry_point <
                    section.VirtualAddress + section.Misc_VirtualSize):
                    try:
                        section_name = section.Name.decode('utf-8').strip('\x00')
                        if any(s in section_name for s in ['.text', '.code', 'CODE', 'TEXT']):
                            is_entry_in_standard = 1
                    except:
                        pass
                    break
            features.append(is_entry_in_standard)

            # 8. 可执行section数量
            num_executable = 0
            num_writable = 0
            num_code_sections = 0

            for section in pe.sections:
                characteristics = section.Characteristics
                is_executable = bool(characteristics & 0x20000000)
                is_writable = bool(characteristics & 0x80000000)
                is_code = bool(characteristics & 0x00000020)

                if is_executable:
                    num_executable += 1
                if is_writable:
                    num_writable += 1
                if is_code:
                    num_code_sections += 1

            features.append(num_executable)
            features.append(num_writable)
            features.append(num_code_sections / max(num_sections, 1))
            features.append(num_imports / max(num_sections, 1))

            # 9. 是否有已知的壳section名称
            has_packer_name = 0
            packer_keywords = ['UPX', 'aspack', 'PECompact', 'Themida',
                             'VMProtect', 'ENIGMA', 'MPRESS', 'FSG']
            for section in pe.sections:
                try:
                    section_name = section.Name.decode('utf-8').strip('\x00')
                    if any(kw in section_name for kw in packer_keywords):
                        has_packer_name = 1
                        break
                except:
                    pass
            features.append(has_packer_name)

            return np.array(features).reshape(1, -1)

        except Exception as e:
            print(f"提取特征时出错: {e}")
            return None

    def calculate_entropy(self, data: bytes) -> float:
        """计算数据的熵值"""
        if not data:
            return 0.0

        counter = Counter(data)
        length = len(data)

        entropy = 0.0
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)

        return entropy

    def train(self, X: np.ndarray, y: np.ndarray):
        """训练模型"""
        # 标准化特征
        X_scaled = self.scaler.fit_transform(X)

        # 训练模型
        self.model.fit(X_scaled, y)
        self.is_trained = True

        # 输出训练信息
        print(f"\n训练完成!")
        print(f"样本数量: {len(X)}")
        print(f"特征数量: {X.shape[1]}")

        # 特征重要性
        importances = self.model.feature_importances_
        print("\n特征重要性:")
        for name, importance in sorted(zip(self.feature_names, importances),
                                      key=lambda x: x[1], reverse=True):
            print(f"  {name:30s}: {importance:.4f}")

    def predict(self, filepath: str) -> Dict:
        """预测单个文件"""
        if not self.is_trained:
            return {'error': '模型未训练'}

        try:
            pe = pefile.PE(filepath)
            features = self.extract_features(pe)

            if features is None:
                return {'error': '无法提取特征'}

            # 标准化并预测
            features_scaled = self.scaler.transform(features)
            prediction = self.model.predict(features_scaled)[0]
            probability = self.model.predict_proba(features_scaled)[0]

            result = {
                'file': filepath,
                'is_packed': bool(prediction),
                'confidence': float(max(probability)),
                'probability_packed': float(probability[1]) if len(probability) > 1 else 0
            }

            return result

        except Exception as e:
            return {'error': str(e)}

    def save(self, filepath: str):
        """保存模型"""
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'is_trained': self.is_trained,
            'feature_names': self.feature_names
        }

        with open(filepath, 'wb') as f:
            pickle.dump(model_data, f)

        print(f"模型已保存到: {filepath}")

    def load(self, filepath: str):
        """加载模型"""
        with open(filepath, 'rb') as f:
            model_data = pickle.load(f)

        self.model = model_data['model']
        self.scaler = model_data['scaler']
        self.is_trained = model_data['is_trained']
        self.feature_names = model_data.get('feature_names', self.feature_names)

        print(f"模型已从 {filepath} 加载")


def create_training_dataset(packed_dir: str, unpacked_dir: str,
                            max_per_class: int = 100) -> Tuple[np.ndarray, np.ndarray]:
    """从两个目录提取特征。

    ``max_per_class`` 限制每个类别最多读取的样本数，避免一次训练耗时过长。
    训练前会按路径排序，保证同一目录下的读取顺序可复现。
    """

    X = []
    y = []

    detector = MLPackerDetector()

    print("\n处理加壳样本...")
    packed_files = []
    for root, _dirs, files in os.walk(packed_dir):
        for file in files:
            if file.endswith(('.exe', '.dll')):
                packed_files.append(os.path.join(root, file))

    for filepath in sorted(packed_files)[:max_per_class]:
        try:
            pe = pefile.PE(filepath)
            features = detector.extract_features(pe)
            if features is not None:
                X.append(features[0])
                y.append(1)
                print(f"✓ {os.path.basename(filepath)}")
        except Exception as e:
            print(f"✗ {os.path.basename(filepath)}: {e}")

    print("\n处理未加壳样本...")
    unpacked_files = []
    for root, _dirs, files in os.walk(unpacked_dir):
        for file in files:
            if file.endswith(('.exe', '.dll')):
                unpacked_files.append(os.path.join(root, file))

    for filepath in sorted(unpacked_files)[:max_per_class]:
        try:
            pe = pefile.PE(filepath)
            features = detector.extract_features(pe)
            if features is not None:
                X.append(features[0])
                y.append(0)
                print(f"✓ {os.path.basename(filepath)}")
        except Exception as e:
            print(f"✗ {os.path.basename(filepath)}: {e}")

    return np.array(X), np.array(y)


def main():
    configure_stdio()
    parser = argparse.ArgumentParser(
        description='基于机器学习的壳检测器',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例用法:
  # 预测文件
  %(prog)s predict program.exe

  # 训练模型
  %(prog)s train --packed ./packed_samples --unpacked ./unpacked_samples

  # 批量预测
  %(prog)s predict *.exe -b
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='子命令')

    # 预测命令
    predict_parser = subparsers.add_parser('predict', help='预测文件是否加壳')
    predict_parser.add_argument('files', nargs='+', help='要预测的文件')
    predict_parser.add_argument('-m', '--model', default='ml_packer_model.pkl',
                               help='模型文件路径')
    predict_parser.add_argument('-b', '--batch', action='store_true', help='批量模式')
    predict_parser.add_argument('-v', '--verbose', action='store_true')

    # 训练命令
    train_parser = subparsers.add_parser('train', help='训练模型')
    train_parser.add_argument('--packed', required=True, help='加壳样本目录')
    train_parser.add_argument('--unpacked', required=True, help='未加壳样本目录')
    train_parser.add_argument('--max-per-class', type=int, default=100,
                              help='每类最多使用的样本数 (默认: 100)')
    train_parser.add_argument('-o', '--output', default='ml_packer_model.pkl',
                             help='输出模型文件')

    args = parser.parse_args()

    if args.command == 'predict':
        detector = MLPackerDetector()

        # 加载模型
        if os.path.exists(args.model):
            detector.load(args.model)
        else:
            print(f"❌ 模型文件不存在: {args.model}")
            print("请先使用 'train' 命令训练模型")
            return 1

        # 预测文件（补充展开 Windows 命令行未展开的通配符）
        files = expand_input_files(args.files)
        if not files:
            print('没有找到可预测的文件')
            return 1

        if len(files) == 1 and not args.batch:
            filepath = files[0]
            result = detector.predict(filepath)

            if 'error' in result:
                print(f"❌ 错误: {result['error']}")
                return 1

            print("\n" + "="*60)
            print(f"文件: {result['file']}")
            print("="*60)
            print(f"是否加壳: {'是 🔒' if result['is_packed'] else '否 ✓'}")
            print(f"置信度: {result['confidence']:.2%}")
            print(f"加壳概率: {result['probability_packed']:.2%}")
            print("="*60)

        else:
            # 批量预测
            print("\n批量预测结果:")
            print("-" * 60)

            for filepath in files:
                result = detector.predict(filepath)

                if 'error' in result:
                    print(f"{os.path.basename(filepath):40s} -> 错误: {result['error']}")
                    continue

                status = "🔒 加壳" if result['is_packed'] else "✓  未加壳"
                print(f"{os.path.basename(filepath):40s} -> {status} ({result['probability_packed']:.2%})")

                if args.verbose:
                    print(f"  置信度: {result['confidence']:.2%}")

    elif args.command == 'train':
        print("\n基于机器学习的壳检测器 - 训练模式")
        print("="*60)

        if not os.path.isdir(args.packed):
            print(f"❌ 加壳样本目录不存在: {args.packed}")
            return 1

        if not os.path.isdir(args.unpacked):
            print(f"❌ 未加壳样本目录不存在: {args.unpacked}")
            return 1

        if args.max_per_class < 1:
            print("❌ --max-per-class 必须大于 0")
            return 1

        # 创建数据集
        X, y = create_training_dataset(args.packed, args.unpacked,
                                       max_per_class=args.max_per_class)

        if len(X) == 0:
            print("\n❌ 没有成功提取任何特征")
            return 1

        class_counts = np.bincount(y.astype(int), minlength=2)
        if class_counts[0] == 0 or class_counts[1] == 0:
            print("\n❌ 两个类别都必须至少有一个可用样本（加壳、未加壳各至少 1 个）")
            return 1

        print(f"\n数据集大小: {len(X)} 个样本")
        print(f"  加壳样本: {sum(y)}")
        print(f"  未加壳样本: {len(y) - sum(y)}")

        detector = MLPackerDetector()

        # 只有在样本足够、且每类至少 2 个时才做分层留出评估；
        # 小数据集仅用于训练示例，给出的准确率没有统计意义。
        if len(X) >= 10 and class_counts.min() >= 2:
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )

            detector.train(X_train, y_train)

            # 评估模型
            y_pred = detector.model.predict(detector.scaler.transform(X_test))
            accuracy = metrics.accuracy_score(y_test, y_pred)

            print(f"\n测试集准确率: {accuracy:.2%}")
            print("\n分类报告:")
            print(metrics.classification_report(y_test, y_pred,
                                              labels=[0, 1],
                                              target_names=['未加壳', '加壳'],
                                              zero_division=0))
        else:
            print("\n⚠️  样本数量太少或某类样本不足 2 个，跳过留出集评估")
            detector.train(X, y)

        # 保存模型
        detector.save(args.output)

    else:
        parser.print_help()

    return 0


if __name__ == '__main__':
    sys.exit(main())
