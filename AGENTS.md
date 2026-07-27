# AutoPoc — AI Agent 指引

## 项目结构

```
AutoPoc/
├── backend/      # FastAPI 后端
└── frontend/     # React + Vite + shadcn/ui 前端
```

---

## 前端开发规范

### 技术栈

| 工具 | 版本/说明 |
|------|-----------|
| 框架 | React 19 + TypeScript |
| 构建 | Vite 8 |
| UI 组件库 | **shadcn/ui**（style: base-nova） |
| 样式 | Tailwind CSS v4（CSS 变量主题） |
| 图标 | lucide-react |
| 路由 | react-router-dom v7 |

### 核心约束

1. **所有 UI 组件必须优先使用 shadcn/ui**，不得自行手写等价的按钮、输入框、卡片、表格、徽章等基础组件。
2. 添加新组件前先用 CLI 安装：
   ```bash
   cd frontend
   npx shadcn@latest add <component-name>
   ```
   安装后组件源码位于 `frontend/src/components/ui/`，可按需修改。
3. **禁止写裸 CSS class**（如 `.my-button { ... }`），样式统一用 Tailwind utility class 或修改 `src/index.css` 里的 CSS 变量。
4. **主题为暗色**，`index.css` 中 `:root` 已设为暗色变量，`<html>` 带有 `class="dark"`，不得在代码中强制切换为亮色。
5. 路径别名 `@/` 指向 `frontend/src/`，始终使用该别名而非相对路径跨目录引用。

### 目录约定

```
frontend/src/
├── api.ts                   # 所有 API 调用，集中在此文件
├── components/
│   ├── ui/                  # shadcn 组件（由 CLI 生成，不要手动新建）
│   ├── AppLayout.tsx        # 全局布局 + 导航
│   └── *.tsx                # 业务组件
├── pages/                   # 路由页面组件
├── lib/
│   ├── utils.ts             # shadcn cn() 工具
│   └── status.ts            # 状态 → 颜色映射工具
└── index.css                # 全局样式 & CSS 变量（shadcn 主题）
```

### 状态 Badge

统一使用 `src/components/StatusBadge.tsx` 渲染状态标签，不要在各页面内联重复实现。

### 新增页面步骤

1. 在 `frontend/src/pages/` 新建 `XxxPage.tsx`
2. 在 `frontend/src/App.tsx` 注册路由
3. 在 `frontend/src/components/AppLayout.tsx` 的 `NAV` 数组中加入导航项（如需展示在导航栏）

---

## 后端开发规范

详见 `backend/` 目录，后端使用 FastAPI + SQLite，此处不展开。
