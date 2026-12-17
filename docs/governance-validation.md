# 验证学校账号流程

在 Conda 环境运行 python -m pytest tests/test_school_accounts.py tests/test_governance.py tests/test_analytics.py。测试创建临时库并覆盖开户、越权、审批、恢复默认昵称、邮件验证、封禁、应用可见性和请求分类。

联调时使用测试账号登录各站。提交昵称后检查旧昵称，审批后在各站刷新受保护页面。管理员可在审计中心按站点和时间查看访问，在账号审计详情按操作名 admin.nickname 查找决定。确认索引不含请求正文和查询参数。
