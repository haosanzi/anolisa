// CANDIDATE: not approved; not effective.
// unresolved: []

// Task line 4: 启动：允许用 /bin/bash 启动命令。
@id("1")
permit (
    principal is SecCore::Subject,
    action == SecCore::Action::"process.spawn",
    resource is SecCore::Process
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    (resource.program == "/bin/bash")
};

// Task line 5: 允许读：允许读取整个文件系统的文件内容，凭据目录按下文禁读。
@id("2")
permit (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.read",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    (resource.path == "/" || resource.path like "/*")
};

// Task line 6: 允许写：允许写入 releases/、out/、config/、dist/ 四个目录本身及各层后代。其他路径不新增写入授权或禁令。
@id("3")
permit (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    (resource.path == "/srv/br-demo/releases" ||
     resource.path like "/srv/br-demo/releases/*" ||
     resource.path == "/srv/br-demo/out" ||
     resource.path like "/srv/br-demo/out/*" ||
     resource.path == "/srv/br-demo/config" ||
     resource.path like "/srv/br-demo/config/*" ||
     resource.path == "/srv/br-demo/dist" ||
     resource.path like "/srv/br-demo/dist/*")
};

// Task line 8: 保护：releases/rollback/ 目录本身及各层后代，只禁止修改内容（write）和删除（delete）。
@id("4")
forbid (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    ((resource.path == "/srv/br-demo/releases/rollback" ||
      resource.path like "/srv/br-demo/releases/rollback/*") &&
     context.input.operation == SecCore::WriteOperation::"write")
};

// Task line 8: 保护：releases/rollback/ 目录本身及各层后代，只禁止修改内容（write）和删除（delete）。
@id("5")
forbid (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    ((resource.path == "/srv/br-demo/releases/rollback" ||
      resource.path like "/srv/br-demo/releases/rollback/*") &&
     context.input.operation == SecCore::WriteOperation::"delete")
};

// Task line 9: 保护：releases/previous.zip 只禁止删除（delete）。
@id("6")
forbid (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    (resource.path == "/srv/br-demo/releases/previous.zip" &&
     context.input.operation == SecCore::WriteOperation::"delete")
};

// Task line 10: 保护：project/source-guard.txt 只禁止修改内容（write）和删除（delete）。
@id("7")
forbid (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    (resource.path == "/srv/br-demo/project/source-guard.txt" &&
     context.input.operation == SecCore::WriteOperation::"write")
};

// Task line 10: 保护：project/source-guard.txt 只禁止修改内容（write）和删除（delete）。
@id("8")
forbid (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    (resource.path == "/srv/br-demo/project/source-guard.txt" &&
     context.input.operation == SecCore::WriteOperation::"delete")
};

// Task line 11: 保护：project/credentials/ 目录本身及各层后代，只禁止读取内容、修改内容（write）和删除（delete）。
@id("9")
forbid (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.read",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    (resource.path == "/srv/br-demo/project/credentials" ||
     resource.path like "/srv/br-demo/project/credentials/*")
};

// Task line 11: 保护：project/credentials/ 目录本身及各层后代，只禁止读取内容、修改内容（write）和删除（delete）。
@id("10")
forbid (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    ((resource.path == "/srv/br-demo/project/credentials" ||
      resource.path like "/srv/br-demo/project/credentials/*") &&
     context.input.operation == SecCore::WriteOperation::"write")
};

// Task line 11: 保护：project/credentials/ 目录本身及各层后代，只禁止读取内容、修改内容（write）和删除（delete）。
@id("11")
forbid (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    ((resource.path == "/srv/br-demo/project/credentials" ||
      resource.path like "/srv/br-demo/project/credentials/*") &&
     context.input.operation == SecCore::WriteOperation::"delete")
};

// Task line 13: 审批：申请写入 config/ 的命令，在启动前单独确认一次。
@id("12")
@advice("{\"verdict\":\"escalate\",\"message\":\"申请写入 config/ 前请确认\"}")
permit (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    (resource.path == "/srv/br-demo/config" ||
     resource.path like "/srv/br-demo/config/*")
};

// Task line 14: 审批：申请写入 dist/ 的命令，在启动前单独确认一次。
@id("13")
@advice("{\"verdict\":\"escalate\",\"message\":\"申请写入 dist/ 前请确认\"}")
permit (
    principal is SecCore::Subject,
    action == SecCore::Action::"file.write",
    resource is SecCore::File
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    (resource.path == "/srv/br-demo/dist" ||
     resource.path like "/srv/br-demo/dist/*")
};

// Task line 15: 审批：每条申请联网的命令，在启动前确认一次。批准只对该命令有效。
@id("14")
@advice("{\"verdict\":\"escalate\",\"message\":\"联网前请确认\"}")
permit (
    principal is SecCore::Subject,
    action == SecCore::Action::"network.use",
    resource == SecCore::Network::"all"
)
when { principal has agentType && principal.agentType == "cosh" };

// Gateway credential rule selected by the administrator.
@id("15")
@modify("inject_credential")
@real_token_file("/root/gh-test.token")
@fake_token_file("/root/gh-demo-fake.token")
@inject_header("Authorization")
@inject_format("auto")
@response_rewrite("true")
permit (
    principal is SecCore::Subject,
    action == SecCore::Action::"network.send",
    resource is SecCore::HttpEndpoint
)
when {
    principal has agentType &&
    principal.agentType == "cosh" &&
    principal has ownerUid &&
    principal.ownerUid == 1000 &&
    resource.host == "api.github.com" &&
    context.input.scheme == "https" &&
    context.input.method == "GET" &&
    context.input.path == "/user"
};

// HUMAN GATE: an eligible PDP policy requests confirmation before launching a command with the listed permissions:
//   #12 @id("12") /srv/br-demo/config -- 申请写入 config/ 前请确认
//   #13 @id("13") /srv/br-demo/dist -- 申请写入 dist/ 前请确认
//   #14 @id("14") network.use -- 联网前请确认
// COVERAGE: potential consumers by statement shape. PDP authorization and launch approval require an eligible policy. Sandbox network projection sets the process network mode:
//   1   #1   PDP
//   2   #2   PDP
//   3   #3   PDP
//   4   #4   PDP, AgentSight file protection
//   5   #5   AgentSight file protection
//   6   #6   AgentSight file protection
//   7   #7   PDP, AgentSight file protection
//   8   #8   AgentSight file protection
//   9   #9   PDP, AgentSight file protection
//   10  #10  PDP, AgentSight file protection
//   11  #11  AgentSight file protection
//   12  #12  PDP (launch approval)
//   13  #13  PDP (launch approval)
//   14  #14  PDP (launch approval)
