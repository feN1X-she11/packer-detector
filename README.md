# PE Packer Detector

一个用于学习 PE 文件结构与加壳特征的轻量启发式检测器，支持单文件/批量命令行检测、可选的机器学习实验版本，以及一个交互式演示菜单。

> **项目定位**：个人学习与研究用途的初筛工具。它只解析 PE 结构，不运行被检测程序，也不是杀毒引擎、沙箱或确定性的加壳判定器。当前仓库**没有附带已训练的模型或标注数据集，也没有经过基准测试的准确率数字**。

## 功能

基础版对每个 PE 文件运行 5 种启发式检查，逐项给出结果和原因：

| 方法 | 观察什么 | 主要局限 |
| --- | --- | --- |
| Section 名称检测 | 是否出现已知壳常用的 section 名称（完整名称、忽略大小写匹配） | 名称可被修改；命中只是命名特征 |
| 导入表分析 | 解析到的导入函数数量是否低于阈值 | 小程序、特殊编译器、.NET 程序也可能导入很少 |
| 入口点检测 | 入口点是否落在名称不常见的可执行 section | 自定义入口点不一定代表加壳；高级壳可保留常见段名 |
| 熵值分析 | 是否有 section 的字节香农熵高于阈值 | 压缩资源、加密资源、正常压缩数据也会高熵 |
| Section 异常检测 | 是否有名称不常见但带可执行/代码标志的 section | 插件、特殊编译器也可能如此 |

综合状态根据命中的方法数量和高置信度规则投票得出：

| `final_status` | 含义 |
| --- | --- |
| `PACKED` | 至少 3 个方法命中，或至少 2 个高置信度规则命中 |
| `LIKELY_PACKED` | 2 个方法命中 |
| `SUSPICIOUS` | 1 个方法命中 |
| `NO_INDICATORS` | 没有命中内置规则，**不等于证明未加壳** |

这里的 `HIGH` / `MEDIUM` / `LOW` 表示规则命中的强弱，不是经过校准的概率。请结合 `-v` 的逐项原因判断，并用其他工具或人工分析交叉验证。

## 环境与安装

- Python 3.9+
- 依赖见 [requirements.txt](requirements.txt)（`pefile`；机器学习版本另需 `numpy`、`scikit-learn`）

```bash
# 先克隆或下载本仓库，然后进入项目目录
cd packer_detector

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

python -m pip install -r requirements.txt
```

如果只需要基础检测而不使用机器学习功能，可以只安装 `pefile`。

## 命令行使用

```bash
# 检测单个 PE 文件（只读解析，不执行它）
python packer_detector.py program.exe

# 查看每种方法的明细、原因与 section 熵值
python packer_detector.py program.exe -v

# 批量检测；通配符在未由 shell 展开时会由程序补充展开
python packer_detector.py -b *.exe

# 对照你的样本集调整两个启发式阈值
python packer_detector.py program.exe --imports-threshold 3 --entropy-threshold 7.0
```

也可以运行交互式菜单：

```bash
python demo.py
```

运行后按菜单提示输入文件路径或样本目录即可。

## 机器学习实验版（可选）

`ml_packer_detector.py` 会从 PE 文件提取 18 维结构特征，使用随机森林分类器。它**只是实验性示例**：仓库不包含训练数据、模型或可信的评测结果。不要把在训练集/留出集上的示例输出当作跨样本的泛化能力。

```bash
# 准备你自己有权使用、带标签的两类样本目录（这里不放样本文件）
python ml_packer_detector.py train \
  --packed ./packed_samples \
  --unpacked ./unpacked_samples \
  --max-per-class 100 \
  --output ml_packer_model.pkl

# 预测
python ml_packer_detector.py predict program.exe --model ml_packer_model.pkl

# 批量预测（也支持通配符）
python ml_packer_detector.py predict *.exe --model ml_packer_model.pkl -b
```

实现说明：

- 每个类别默认最多读取 100 个 `.exe` / `.dll` 文件，按路径排序后处理，可用 `--max-per-class` 调整。
- 至少需要两个类别各一个可用样本；样本量足够时（总数不少于 10 且每类至少 2 个）才做一次分层留出集演示评估，否则在全部数据上训练并跳过评估。
- 评估只是随机划分的一次小规模演示，不能替代独立的、防泄漏的测试集。
- 模型使用 Python `pickle` 保存。**只加载你信任的模型文件**；反序列化不受信任的 pickle 可能执行任意代码。
- 训练前请确保收集和运行样本符合适用法律与授权范围。

## 项目结构

```text
packer_detector/
├── packer_detector.py         # 五种启发式规则 + 命令行入口
├── ml_packer_detector.py      # 可选：18 维特征 + 随机森林实验版
├── demo.py                    # 交互式演示菜单
├── test_samples.py            # 手动冒烟脚本（不是准确率评测）
├── tests/                     # 不依赖样本文件的单元/CLI 冒烟测试
├── ALGORITHM_EXPLANATION.md   # 算法与局限说明
├── requirements.txt
├── LICENSE
└── .gitignore
```

## 测试

测试不依赖真实的恶意软件或加壳样本文件，使用合成的 section 对象验证规则与边界情况：

```bash
python -m unittest discover -s tests -v
```

`test_samples.py` 是另一个手动冒烟工具，只会在本机目录找一些可执行文件，逐个运行检测并打印输出。它没有真实标签，**不是准确率评测**，也不应把系统自带程序当作“未加壳”的标准答案。

## 已知限制

- 只解析 Windows PE 格式；不检测 ELF、Mach-O、脚本等。
- 只是静态启发式与名称表匹配，修改 section 名、伪造导入表或使用更高级保护即可影响结果。
- 没有动态执行、内存转储、脱壳或数字签名验证。
- 内置 section 名称表是经验规则，不是完整壳数据库；命中的壳名也可能有歧义。
- 没有默认准确率、误报率或漏报率；需要在明确标注、来源合法的数据集上自行评测。
- 在本机 Windows 的 `notepad.exe` 上运行 -v 得到 `SUSPICIOUS`（1/5 命中：入口段是 `.text`，但存在名为 `fothk` 的可执行 section）。这说明系统自带程序也会触发启发式信号，且系统程序不天然等于“未加壳”的标准答案，不能只凭状态下结论。
- 不保证对畸形/恶意构造的 PE 文件完全安全；请更新依赖并在隔离、无重要数据的分析环境中处理来源不明的样本。

## 安全与合规

本项目用于授权的安全研究、教学与防御性分析。不要用它判断未知文件的“安全/不安全”；检测到加壳只表示值得进一步分析。不要把恶意样本或任何机密信息提交到本仓库。

## License

[MIT](LICENSE)
