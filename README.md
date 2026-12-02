# AI 生成图片识别服务

给图片平台用的 AI 生成图片识别 API。**分层取证 + 三态结论**，不是"接一家 AI 检测器"。

核心理由：SynthID 检测器无公开 API 且条款禁止程序化调用；商用分类器误报代价极高
（真人被误判为 AI 的后果远大于漏掉一张）。所以证据按强度分层，弱证据永远推翻不了元数据。

## 快速开始

```bash
pip install -r requirements.txt        # 可选依赖缺失也能跑，会降级并明示
python tools/make_samples.py           # 生成 5 张样例图
python run.py                          # http://127.0.0.1:5000/
python tools/selftest.py               # 19 项自检（引擎 + 接口）
python tools/http_smoke.py             # 服务起来后跑真实 HTTP 冒烟
```

## 项目结构

```
ai-image-detector/
├── app.py                     应用工厂（蓝图注册、CSP、错误处理）
├── config.py                  全部配置与阈值，只读环境变量
├── run.py                     开发入口
├── wsgi.py                    生产入口（waitress-serve wsgi:app）
│
├── core/                      识别内核，不依赖 Flask，可单独复用
│   ├── evidence.py            Evidence 模型 + SIGNATURES 签名库（改这里就能加生成器）
│   ├── probes.py              四层探针：bytes / exif / c2pa / classifier
│   └── judge.py               证据 → 三态结论（唯一允许下结论的地方）
│
├── api/                       接口层
│   ├── routes.py             detect / batch / record / stats / health / index
│   └── demo.py               样例下发与随机样例生成（白名单防穿越）
│
├── store/
│   └── db.py                 sqlite 审计存档 + 同 sha256 缓存
│
├── demo/                     demo 页面
│   ├── templates/index.html
│   └── static/{app.css,app.js}
│
├── tools/
│   ├── make_samples.py       生成 5 张可自验证样例
│   ├── selftest.py           端到端自检（无框架）
│   └── http_smoke.py         真实 HTTP 冒烟
│
├── samples/                  样例产物
└── data/                     sqlite 落库（自动创建）
```

## 四层取证

| 层 | 依据 | 强度 | 被剥离后 |
|---|---|---|---|
| bytes | C2PA / `AIGC` 字段 / 生成器参数残留（UTF-8 + UTF-16LE 双视图） | 硬 / 强 | 仍能命中强证据 |
| exif | EXIF/XMP 的 Software、parameters | 强 / 软 | 一次转码即丢 |
| c2pa | 官方 SDK 验签，看 `digitalSourceType` | 硬（最高） | 截图/重编码即丢 |
| classifier | Sightengine 概率（可选） | 软，封顶 40 分 | 仍可判断 |

## 三态结论与口径

| verdict | 含义 | 可对外表述 |
|---|---|---|
| `AI_CONFIRMED` | 有可验签硬证据 | 确认 AI 生成 |
| `AI_SUSPECTED` | 仅强证据或分类器 | 疑似，需人工复核 |
| `NO_AI_EVIDENCE` | 未发现任何标识 | **不能说"人工创作"** |

`label_stripped=true` = 有生成器残留但合规声明字段全无 → 疑似**人为清除标识**，
这是封号/维权的依据，比"检测出 AI"更有价值。

## 接口

```bash
# 单张（multipart，平台上传流程直接对接）
curl -F "file=@photo.jpg" http://127.0.0.1:5000/api/v1/detect

# 裸二进制（内部管道省一次 multipart 解析）
curl -H "Content-Type: image/png" --data-binary @photo.png \
     http://127.0.0.1:5000/api/v1/detect

# 批量（最多 10 张，单张失败不影响其余）
curl -F "files=@a.jpg" -F "files=@b.png" http://127.0.0.1:5000/api/v1/detect/batch

# 按 sha256 调取存档（客户申诉时原样出示）
curl http://127.0.0.1:5000/api/v1/record/<sha256>

# 探针健康度（缺哪层一眼可见）
curl http://127.0.0.1:5000/api/v1/health
```

`?force=1` 跳过 sha256 缓存强制重算。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `AID_API_TOKEN` | 空 | 留空 = 本地免鉴权；生产必须设置，请求头带 `X-Api-Token` |
| `AID_DATA_DIR` | `./data` | sqlite 与产物目录 |
| `AID_MAX_BYTES` | 20MB | 单文件上限 |
| `AID_PORT` | 5000 | 开发端口 |
| `SIGHTENGINE_API_USER/SECRET` | 空 | 留空则跳过分类器，接口照常工作 |

## 为什么必须落库

客户对"判定为 AI"提异议时，你得能证明：识别的是哪一份字节（sha256）、何时、
看到了什么证据、当时有没有降级。**没有这份记录的鉴定结论，在争议里等于零。**

## 已知限制

- SynthID 无法 API 化（Google 条款禁止程序化调用），代码不覆盖它。

## 篡改鲁棒性实测（`python tools/tamper_matrix.py`）

同一张 C2PA 图经过 14 种加工，入库后重新查库：

| 结论 | 实测 |
|---|---|
| 元数据层（硬证+强证）归零 | **14/14** |
| 像素仍可同源回溯（≤12 bit） | **14/14** |
| 其中继承回 AI_CONFIRMED | **14/14** |
| 可判定"主动删除标识" | 1/14（保留软件名+精准删声明那种） |

推论：**元数据是最廉价的一层，一次 JPEG 重编码就全灭；像素指纹是唯一不可清洗的一层。**
所以入库（`POST /api/v1/library`）不是可选优化，是这个系统能否成立的前提。

`label_stripped_by_edit` 只在"命中已存档 AI 原图 + 本副本零合规字段 + 不是截图产物"
时才为真，对应 GB 45438-2025 第九条；无原图时一律不指控，避免误判。
- 截图/重拍后元数据全丢 → 三层全部失效，只剩分类器；此时只出 `AI_SUSPECTED`。
- c2pa-python 未安装时 `degraded` 会明示 `c2pa_sdk_missing`，不会假装正常。
- 生产请用 `waitress-serve --port=5000 wsgi:app`，Flask 自带 dev server 不可对外。
