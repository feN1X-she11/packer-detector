# 检测算法与局限说明

本文档对应当前仓库的实现，目的是解释每个信号从何而来、为什么会误判，以及如何做可复现的后续评测。

## 1. 什么是“壳”

PE 文件加壳/保护工具通常会在原始代码外增加一层加载逻辑：程序先执行壳代码，由它在内存中解压、解密或转换原始内容，再跳回原程序逻辑。常见用途包括压缩、软件保护、授权/反调试等；恶意软件也会用类似技术隐藏自身。

这是一个**启发式问题**，不是由某一个字段决定的二分类真值。名称、导入表、入口点、熵和 section 权限都可能被正常程序、编译器或保护工具改写。本工具给出的只是“有这些迹象，值得继续看”。

## 2. 五项启发式规则

### 2.1 Section 名称特征

代码读取每个 section 的 8 字节名称，按 null 截断并忽略大小写，与内置表中的名称做**完整匹配**。例如：

```python
PACKER_SECTIONS = {
    'UPX': ['UPX0', 'UPX1', 'UPX2', 'UPX3'],
    'MPRESS': ['.mpress', '.mpress1', '.mpress2'],
    # ...
}
```

- 命中：`is_packed=True`，`confidence="HIGH"`，返回命中的壳名列表和所有 section 名称。
- 未命中：`confidence="NONE"`。
- 这里不做子串匹配，也不会把通用的 `.data` 当作某个壳的特征。旧版本中的宽泛匹配已经移除。
- 局限：名称可被随意改名；不同工具/壳可能共享类似名称（例如 `.aspack` / `.adata` 同时出现在多个条目里），所以 `detected_packers` 可能是多个候选，而不是确定归因。

### 2.2 导入表分析

`pefile` 解析 PE 导入目录后，统计导入函数与 DLL 的数量。默认阈值是 5：

```python
is_packed = import_count < threshold
```

- 命中：`confidence="MEDIUM"`。
- 未命中：`confidence="NONE"`。
- 直观依据：加壳后原始导入表可能被压缩或由壳动态解析，因此显式导入可能很少。
- 局限：小程序、静态链接程序、部分编译器/语言运行时、.NET 程序等也可能几乎没有传统导入；损坏或截断的导入表也会得到低数量。仅凭这一项不能下结论。

### 2.3 入口点所在 section

读取 `OptionalHeader.AddressOfEntryPoint`，在 PE section 的虚拟地址范围内定位它。如果 section 名（忽略大小写）是 `.text`、`.code`、`code` 或 `text`，视为常见代码段；否则记为命中。若地址无法映射到任何 section，则记为命中但只给 `LOW` 证据强度。

- 命中：`confidence="HIGH"`（入口点位于名称不常见的 section）。
- 未命中：`confidence="NONE"`。
- 局限：编译器、链接器、加壳工具都能自定义或保留入口点所在段名；把壳代码放到 `.text` 中也不困难。该规则只能算辅助信号。

### 2.4 熵值分析

对每个 section 的原始数据计算字节香农熵：

```text
H = -Σ p(x) · log2(p(x))，x 为 0..255 的字节值
```

- 熵为 0 表示字节单一；均匀分布时接近 8。
- 默认 `entropy > 7.5` 记为高熵 section，命中时 `confidence="HIGH"`；否则 `confidence="NONE"`。
- 平均熵仅用于展示，**不参与**命中判定，避免“平均值超过隐藏阈值但原因却显示正常”的不一致。
- 高熵通常出现在压缩、加密或随机数据中，但资源节里的压缩图标、签名/附加数据、正常的打包资源也可能高熵；有些 UPX 样本的某些 section 熵也不一定很高。该信号既会误报也会漏报。

### 2.5 Section 权限/命名异常

检查带 `IMAGE_SCN_MEM_EXECUTE`（0x20000000）或 `IMAGE_SCN_CNT_CODE`（0x00000020）标志的 section。如果名称不在常见代码段集合中，就记录异常并把该方法标为命中，`confidence="MEDIUM"`。

- 这是弱辅助信号：合法插件、JIT、特殊编译器输出也可能出现不常见但可执行的 section。
- 本实现不检查 RWX、数字签名、TLS 回调、资源或重叠 section 等更复杂特征。

## 3. 综合判定

五种方法各有一票（`is_packed` 布尔值），另统计命中的方法里 `confidence="HIGH"` 的数量。设 `votes` 为命中数、`hc` 为命中且高证据强度的数量：

```python
if votes >= 3 or hc >= 2:
    final_status, overall_confidence = "PACKED", "HIGH"
elif votes >= 2:
    final_status, overall_confidence = "LIKELY_PACKED", "MEDIUM"
elif votes == 1:
    final_status, overall_confidence = "SUSPICIOUS", "LOW"
else:
    final_status, overall_confidence = "NO_INDICATORS", "LOW"
```

含义与边界：

- `HIGH` / `MEDIUM` / `LOW` 是规则强弱，不是统计概率；没有做阈值校准或独立验证。
- `NO_INDICATORS` 只表示五种规则都没命中，不表示程序已脱壳或安全。
- `PACKED` 也只表示多个启发式信号同时出现，应查看 `-v` 的逐项结果并交叉验证。
- `run_all_detections()` 每次调用都会清空上一次的结果，避免复用对象时重复累计票数。

## 4. 机器学习实验版

`ml_packer_detector.py` 从 PE 提取 18 维手工特征，用随机森林（100 棵树、`random_state=42`）做二分类。特征包括：

- section 数、导入函数数、导入 DLL 数、导出数、资源目录条目数；
- 入口点所在 section 与 `.text` 的熵、最高/平均/标准差 section 熵；
- `SizeOfImage`、`SizeOfHeaders`；
- 入口点是否在名称常见的代码段；
- 可执行/可写/代码 section 的数量及占比、section 平均导入数；
- 是否命中内置壳名称关键词。

流程与限制：

1. 从用户提供的 `packed` 和 `unpacked` 目录读取 `.exe` / `.dll`，每个类别默认最多 100 个，按排序后的路径依次处理。
2. 两类都必须至少有一个成功提取特征的样本。总样本不少于 10 且每类不少于 2 个时，按 80/20 做一次 `stratify=y` 的随机留出评估；否则跳过评估，在全部样本上训练。
3. 模型与标准化器通过 `pickle` 一起保存。`pickle` 反序列化可执行代码，只加载可信来源的模型。
4. 特征手工选择、没有特征泄漏检查，也没有独立的测试集/交叉验证。若要报告准确率，应使用预先隔离的测试集、每类足够样本，并检查重复样本、同一程序不同版本、同一壳族的泄漏。
5. 不能把本机冒烟运行或小样本训练集上的结果写成一个普适准确率。

## 5. 如何正确评测

可以按下面的最小流程建立可复现实验，但本项目目前没有附带这样的数据与结果：

1. 在授权范围内准备加壳/未加壳样本，记录来源、标签依据、壳类型、架构和文件哈希。
2. 先固定一份不参与调参的留出集；同一程序的不同变体不要同时进入训练和测试。
3. 报告混淆矩阵、精确率、召回率、F1，以及所用阈值和样本量；对类别不平衡给出每类指标。
4. 分别统计不同壳、不同编译器与不同系统组件的误报/漏报；系统程序不天然等于“未加壳”。
5. 保存代码版本、随机种子和样本清单；发布结果时不要包含恶意样本本体或敏感路径。

## 6. 后续可做的改进

- 更精确的导入表解析与特征：按 DLL/API 类别统计，而不是只看数量。
- 校验和异常、重叠 section、RWX 段、TLS 回调、资源与签名信息。
- 真正的带标注数据集、交叉验证和误报分析。
- 面向良性与授权样本的测试夹具；不要提交恶意样本到仓库。
- 与 Detect It Easy、PEStudio、沙箱/人工脱壳等工具交叉验证。

## 7. 参考

- [pefile 文档](https://pefile.readthedocs.io/)
- [Detect It Easy](https://github.com/horsicq/DIE-engine)
- [PyPackerDetect](https://github.com/packing-box/pypackerdetect)
- [UPX](https://upx.github.io/)
