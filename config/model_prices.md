- # 国内主流模型按量价格

    核对日期：2026-12-17。单位：**人民币 / 百万 token**。

    「输入」是缓存未命中价，「缓存命中」是命中部分的输入价。缓存写入、缓存存储、批量推理、音频输入不在本表。同一模型若有峰谷或显式/隐式两套价，分行列出。

    写入 `config/model_prices.json` 时按表中数字原样填写，不换汇。同一模型 ID 只能有一行，DeepSeek 需要先选定空闲或高峰。

    | 厂商     | 模型 ID                    | 输入 | 缓存命中 | 输出 | 说明                                             |
    | -------- | -------------------------- | ---: | -------: | ---: | ------------------------------------------------ |
    | DeepSeek | `deepseek-flash`           |    1 |     0.02 |    4 | V4.1-Flash-1214，空闲                            |
    | DeepSeek | `deepseek-flash`           |    2 |     0.04 |    8 | 同上，高峰                                       |
    | DeepSeek | `deepseek-v4-pro`          |  4.5 |     0.15 | 13.5 | V4-Pro-0813，空闲                                |
    | DeepSeek | `deepseek-v4-pro`          |    9 |     0.30 |   27 | 同上，高峰                                       |
    | 通义     | `qwen4-max`                |   10 |      0.5 |   30 | 华北 2（北京）；显式读取与隐式命中同价           |
    | 通义     | `qwen3.8-max`              |   12 |      1.5 |   36 | 缓存列为隐式命中；显式命中为 1                   |
    | 通义     | `qwen3.8-flash`            |  0.8 |        — |  2.7 | 总表未单列缓存命中价                             |
    | 智谱     | `glm-5.4`                  |    8 |        2 |   28 | 缓存存储限时免费                                 |
    | 智谱     | `glm-5.3-flash`            |  0.8 |     0.23 |  2.8 | 缓存存储限时免费                                 |
    | Kimi     | `kimi-k3.1-pro`            |   13 |     1.30 |   68 | 5 分钟缓存写入另计 13                            |
    | Kimi     | `kimi-k3`                  |   20 |        2 |  100 | 5 分钟缓存写入另计 20                            |
    | 豆包     | `doubao-seed-2.1-pro`      |    6 |     1.20 |   30 | 输入长度 [0, 1024]K，非音频                      |
    | 豆包     | `doubao-seed-2.1-lite`     | 0.80 |     0.16 | 2.70 | 输入长度 [0, 1024]K，非音频                      |
    | MiniMax  | `MiniMax-M4`               |    5 |     0.30 |   20 | 国内按量                                         |
    | MiniMax  | `MiniMax-M3.1-Flash`       |    1 |     0.10 |    4 | 国内按量                                         |
    | 阶跃     | `step-5`                   |    7 |     0.70 |   20 | 官方定价页面已人工核对                           |
    | 阶跃     | `step-5-preview`           |    7 |     0.70 |   20 | 官方定价页面已人工核对；历史账号优惠见下方说明   |
    | 阶跃     | `step-3.7-flash`           | 1.35 |     0.27 |  8.1 | 官方定价页面已人工核对                           |
    | 阶跃     | `step-3.5-flash`           |  0.7 |     0.14 |  2.1 | 官方定价页面已人工核对                           |
    | 阶跃     | `step-3.5-flash-2603`      |  0.7 |     0.14 |  2.1 | 官方定价页面已人工核对；与 `step-3.5-flash` 同价 |
    | 阶跃     | `step-1o-turbo-vision`     |  2.5 |      0.5 |    8 | 官方定价页面已人工核对                           |
    | 小米     | `mimo-v2.6-pro`            |    3 |    0.025 |    6 | 实时推理；缓存写入限时免费                       |
    | 小米     | `mimo-v2.6-flash`          |    1 |     0.02 |    2 | 实时推理；缓存写入限时免费                       |
    | 小米     | `mimo-v2.6-pro-ultraspeed` |   30 |     0.25 |   60 | 实时推理；无批量价                               |

    ## 特殊计费规则

    - DeepSeek 高峰为北京时间工作日 9:00–12:00、14:00–18:00，中国法定节假日除外。其余时段，含周末和法定节假日全天，按空闲价。
    - 阶跃 `step-5-preview`：原价格资料注明，2026-10-14 00:30 前已按量调用过的账号，缓存命中仍为 0.35。上表 0.70 为当前官方定价页面展示的通用价格；历史账号优惠应按账号资格单独判断，不要覆盖通用价格。

    ## 计费口径与核验说明

    - 本表仅列普通输入（缓存未命中）、缓存命中和输出的 Token 单价，不代表完整账单。缓存写入、缓存存储、Batch、音频、联网搜索、服务等级或其他附加费用可能另计。
    - 通义 `qwen3.8-max` 的 1.5 为隐式缓存命中价；显式缓存命中价为 1。显式缓存创建费用不在本表中。
    - 通义 `qwen4-max` 的缓存命中价为 0.5；显式缓存创建费用不在本表中。
    - 阶跃六款模型的输入、缓存命中和输出价格，已根据用户人工打开的阶跃官方定价页面逐项核对；数值与本表一致。
    - 除上述明确标注的核验项外，本文件沿用原始价格表的数据和备注，不应将本次修改理解为对所有厂商、所有附加计费项目完成了重新审计。

    ## 来源

    - DeepSeek：<https://api-docs.deepseek.com/zh-cn/quick_start/pricing/>
    - 通义：<https://help.aliyun.com/zh/model-studio/model-pricing>，`qwen4-max` 缓存读取价见 <https://platform.qianwenai.com/docs/developer-guides/run-and-scale/explicit-cache-qwen4>，`qwen3.8-max` 隐式命中见模型页
    - 智谱：<https://docs.bigmodel.cn/cn/guide/start/pricing>
    - Kimi：<https://www.kimi.com/resources/model-api>
    - 豆包：<https://docs.volcengine.com/docs/ark/model-pricing?lang=zh>
    - MiniMax：<https://platform.minimax.cn/docs/pricing/overview>
    - 阶跃：<https://platform.stepfun.com/docs/zh/guides/pricing/details>
    - 小米 MiMo：<https://mimo.mi.com/docs/zh-CN/pricing>（页面更新时间 2026-11-17）
