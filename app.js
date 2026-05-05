const sqlInput = document.querySelector("#sqlInput");
const partitionsInput = document.querySelector("#partitions");
const analyzeBtn = document.querySelector("#analyzeBtn");
const sampleBtn = document.querySelector("#sampleBtn");
const clearBtn = document.querySelector("#clearBtn");
const copyBtn = document.querySelector("#copyBtn");
const riskBadge = document.querySelector("#riskBadge");
const policyBadge = document.querySelector("#policyBadge");
const policyText = document.querySelector("#policyText");
const stageList = document.querySelector("#stageList");
const oneLine = document.querySelector("#oneLine");
const reviewText = document.querySelector("#reviewText");
const issueList = document.querySelector("#issueList");
const improvedSql = document.querySelector("#improvedSql");
const whyList = document.querySelector("#whyList");

const sampleSql = `SELECT DISTINCT
  e.user_id,
  u.email,
  lower(e.event_name) AS event_name,
  count(*) AS event_count
FROM raw.events e
CROSS JOIN mart.users u
WHERE lower(e.event_name) LIKE '%purchase%'
GROUP BY 1, 2, 3
ORDER BY event_count DESC;`;

const sarcasmByPolicy = {
  pass: "로컬 검토는 통과했습니다. 실행은 여전히 다른 문제입니다. 버튼 하나로 청구서를 부르는 취미는 없으니까요.",
  warn: "수정 권장입니다. 클러스터에게 작은 사과문을 쓰기 전에 쿼리부터 다듬죠.",
  block: "실행 금지입니다. 비용 청구서가 이미 자세를 고쳐 앉았습니다.",
};

const issueCatalog = {
  unsupportedAtTimeZone: {
    category: "syntax",
    severity: "blocker",
    text: "Databricks SQL에서 `AT TIME ZONE` 문법 사용: PostgreSQL 향수를 여기서 태우면 파서가 조용히 안 좋아합니다.",
  },
  sqlServerTop: {
    category: "syntax",
    severity: "blocker",
    text: "SQL Server식 `SELECT TOP n` 사용: Databricks에서는 `LIMIT n`으로 말해야 알아듣습니다.",
  },
  destructiveStatement: {
    category: "safety",
    severity: "blocker",
    text: "변경/삭제 계열 SQL 감지: 리뷰 도구에서 바로 통과시키기에는 너무 활동적입니다.",
  },
  selectStar: {
    category: "scan",
    severity: "high",
    text: "SELECT * 사용: 필요한 컬럼만 읽는 성숙함이 아직 보이지 않습니다.",
  },
  missingWhere: {
    category: "scan",
    severity: "high",
    text: "WHERE 절 없음: 테이블 전체를 산책시키는 구조입니다.",
  },
  missingPartition: {
    category: "scan",
    severity: "high",
    text: "파티션/주요 필터 누락: Delta 파일을 넓고 공평하게 읽겠다는 선언입니다.",
  },
  functionPredicate: {
    category: "scan",
    severity: "medium",
    text: "필터 컬럼에 함수 사용: predicate pushdown과 data skipping에게 작별 인사를 건넵니다.",
  },
  leadingWildcard: {
    category: "scan",
    severity: "medium",
    text: "LIKE 앞쪽 와일드카드: 파일 통계를 조용히 무력화합니다.",
  },
  crossJoin: {
    category: "scan",
    severity: "blocker",
    text: "CROSS JOIN 또는 조인 조건 누락 위험: row explosion을 이벤트로 기획한 듯합니다.",
  },
  orderWithoutLimit: {
    category: "scan",
    severity: "medium",
    text: "ORDER BY에 LIMIT 없음: 정렬 비용을 끝까지 감상하는 구성입니다.",
  },
  ordinalGroupBy: {
    category: "readability",
    severity: "low",
    text: "GROUP BY 숫자 위치 사용: 미래의 유지보수자에게 작은 퍼즐을 남겼습니다.",
  },
  distinctGroupBy: {
    category: "readability",
    severity: "medium",
    text: "DISTINCT와 GROUP BY 혼용: 중복 제거를 두 번 의심하는 신중한, 아니 중복된 접근입니다.",
  },
  unionDistinct: {
    category: "scan",
    severity: "medium",
    text: "UNION 사용: 중복 제거가 필요 없다면 UNION ALL이 덜 비싼 선택입니다.",
  },
  databricksNoLimit: {
    category: "scan",
    severity: "medium",
    text: "Databricks 탐색 쿼리에 LIMIT 없음: 클러스터가 무료라고 생각하는 듯합니다.",
  },
};

function stripComments(sql) {
  return sql
    .replace(/--.*$/gm, "")
    .replace(/\/\*[\s\S]*?\*\//g, " ");
}

function normalize(sql) {
  return stripComments(sql).replace(/\s+/g, " ").trim();
}

function parsePartitions(value) {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function detectIssues(sql, partitions) {
  const clean = normalize(sql);
  const lower = clean.toLowerCase();
  const whereClause = extractWhereClause(lower);
  const hasFrom = /\bfrom\b/i.test(clean);
  const issues = [];

  addIssueIf(issues, "unsupportedAtTimeZone", /\bat\s+time\s+zone\b/i.test(clean));
  addIssueIf(issues, "sqlServerTop", /^\s*select\s+top\s+\d+\b/i.test(clean));
  addIssueIf(issues, "destructiveStatement", isWriteOrDestructiveSql(clean));
  addIssueIf(issues, "selectStar", /\bselect\s+\*/i.test(clean) || /,\s*\*/.test(clean));
  addIssueIf(issues, "missingWhere", hasFrom && !/\bwhere\b/i.test(clean));

  const missingPartitions = partitions.filter((partition) => {
    const escaped = escapeRegExp(partition.toLowerCase());
    return !new RegExp(`\\b${escaped}\\b`).test(whereClause);
  });

  if (partitions.length > 0 && missingPartitions.length > 0) {
    addIssue(issues, "missingPartition", { missingPartitions });
  }

  addIssueIf(issues, "functionPredicate", /\b(where|and|or)\s+(date|cast|substr|substring|lower|upper|trim|coalesce)\s*\(/i.test(clean));
  addIssueIf(issues, "leadingWildcard", /\blike\s+['"]%/i.test(clean));
  addIssueIf(issues, "crossJoin", /\bcross\s+join\b/i.test(clean) || /\bjoin\b(?![\s\S]{0,160}\bon\b)/i.test(clean));
  addIssueIf(issues, "orderWithoutLimit", /\border\s+by\b/i.test(clean) && !/\blimit\s+\d+\b/i.test(clean));
  addIssueIf(issues, "ordinalGroupBy", /\bgroup\s+by\s+\d+(\s*,\s*\d+)*/i.test(clean));
  addIssueIf(issues, "distinctGroupBy", /\bselect\s+distinct\b/i.test(clean) && /\bgroup\s+by\b/i.test(clean));
  addIssueIf(issues, "unionDistinct", /\bunion\b(?!\s+all\b)/i.test(clean));
  addIssueIf(issues, "databricksNoLimit", hasFrom && /\bselect\b/i.test(clean) && !/\blimit\s+\d+\b/i.test(clean));

  return issues;
}

function addIssueIf(issues, id, condition, evidence = {}) {
  if (condition) addIssue(issues, id, evidence);
}

function addIssue(issues, id, evidence = {}) {
  if (issues.some((issue) => issue.id === id)) return;

  issues.push({
    id,
    ...issueCatalog[id],
    evidence,
  });
}

function isWriteOrDestructiveSql(sql) {
  return /^\s*(delete|update|merge|insert|create|replace|drop|truncate|alter|vacuum|optimize)\b/i.test(sql);
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractWhereClause(sql) {
  const whereMatch = sql.match(/\bwhere\b([\s\S]*)/i);
  if (!whereMatch) return "";

  return whereMatch[1].split(/\b(group\s+by|having|qualify|order\s+by|limit)\b/i)[0];
}

function decidePolicy(issues) {
  const blockers = issues.filter((issue) => issue.severity === "blocker" || issue.category === "syntax" || issue.category === "safety");
  const scanScore = issues
    .filter((issue) => issue.category === "scan")
    .reduce((score, issue) => score + severityWeight(issue.severity), 0);

  if (blockers.length > 0) {
    return {
      action: "block",
      title: "실행 금지",
      reason: `${blockers[0].text} 이 앱은 쿼리를 실행하지 않으며, 이 쿼리는 실행 게이트에서도 막아야 합니다.`,
    };
  }

  if (scanScore >= 7) {
    return {
      action: "block",
      title: "실행 금지",
      reason: "스캔 위험이 높아서 실행 게이트에서 막아야 합니다. 클러스터를 난방기처럼 쓰는 계획은 잠시 접어두죠.",
    };
  }

  if (scanScore >= 3 || issues.some((issue) => issue.severity === "medium")) {
    return {
      action: "warn",
      title: "수정 권장",
      reason: "로컬 검토상 수정이 필요합니다. 기본 정책은 실행하지 않음이며, 스캔/정렬/shuffle 비용을 줄인 뒤 별도 승인 흐름으로 넘기세요.",
    };
  }

  return {
    action: "pass",
    title: "검토 통과",
    reason: "로컬 검사 기준으로 큰 차단 사유는 적습니다. 그래도 이 앱은 실행하지 않습니다. 실행 전 EXPLAIN 확인은 데이터인의 양치질 같은 겁니다.",
  };
}

function severityWeight(severity) {
  if (severity === "blocker") return 8;
  if (severity === "high") return 4;
  if (severity === "medium") return 2;
  return 1;
}

function riskLevel(policy) {
  if (policy.action === "block") return "high";
  if (policy.action === "warn") return "medium";
  return "low";
}

function buildStages(issues, policy) {
  const syntaxIssues = issues.filter((issue) => issue.category === "syntax" || issue.category === "safety");
  const scanIssues = issues.filter((issue) => issue.category === "scan");

  return [
    {
      status: syntaxIssues.length > 0 ? "fail" : "pass",
      text: syntaxIssues.length > 0
        ? `로컬 문법/방언 검사 실패: ${syntaxIssues.length}건`
        : "로컬 문법/방언 검사 통과",
    },
    {
      status: scanIssues.length === 0 ? "pass" : policy.action === "block" ? "fail" : "warn",
      text: scanIssues.length > 0
        ? `스캔 가드 감지: ${scanIssues.length}건. 검토 판정은 ${policy.title}입니다.`
        : "스캔 가드 통과: 명백한 full scan 위험은 낮습니다.",
    },
    {
      status: issues.length > 0 ? "warn" : "pass",
      text: issues.length > 0
        ? "수정안 초안 생성 완료. 실제 테이블 의미는 Genie 연동 후 더 정확해집니다."
        : "수정안 필요성이 낮습니다. 보기 드문 평온함입니다.",
    },
    {
      status: "warn",
      text: "Databricks EXPLAIN은 backend 연결 후 `EXPLAIN FORMATTED`로 analyzed/physical plan을 검증합니다.",
    },
    {
      status: "warn",
      text: "Genie 연동 후 테이블/컬럼 맥락 기반 수정안을 이 결과에 합칠 예정입니다.",
    },
  ];
}

function createImprovedSql(sql, partitions, issues) {
  const clean = sql.trim();
  if (!clean) return "-- SQL을 입력하고 분석을 눌러주세요.";

  if (issues.some((issue) => issue.id === "destructiveStatement")) {
    return "-- 실행 금지: 변경/삭제/DDL 계열 SQL은 별도 승인 흐름에서 검토하세요.\n-- 이 앱은 쿼리를 실행하지 않습니다. 리뷰 도구가 DROP을 웃으며 통과시키면 그건 리뷰 도구가 아니라 버튼입니다.";
  }

  if (issues.some((issue) => issue.id === "unsupportedAtTimeZone")) {
    return rewriteAtTimeZoneQuery(clean);
  }

  let improved = rewriteSqlServerTop(clean);
  improved = improved.replace(/\bSELECT\s+\*/i, "SELECT\n  -- 필요한 컬럼만 명시하세요\n  column_1,\n  column_2");

  const missingPartitionIssue = issues.find((issue) => issue.id === "missingPartition");
  const missingPartitions = missingPartitionIssue?.evidence.missingPartitions || [];
  const missingWhere = issues.some((issue) => issue.id === "missingWhere");
  const filterTargets = missingPartitions.length > 0 ? missingPartitions : missingWhere ? partitions : [];

  if (filterTargets.length > 0) {
    improved = addWhereFilters(improved, filterTargets.map(partitionFilterFor));
  } else if (missingWhere) {
    improved = addWhereFilters(improved, ["event_date >= DATE '2026-05-01'"]);
  }

  if (issues.some((issue) => issue.id === "unionDistinct")) {
    improved = improved.replace(/\bUNION\b/gi, "UNION ALL");
  }

  if (issues.some((issue) => issue.id === "orderWithoutLimit" || issue.id === "databricksNoLimit") && !/\blimit\s+\d+\b/i.test(improved)) {
    improved = improved.replace(/;?\s*$/, "\nLIMIT 1000;");
  }

  const comments = ["-- Databricks: EXPLAIN FORMATTED로 실제 physical plan을 확인하세요."];

  if (issues.some((issue) => issue.id === "crossJoin")) {
    comments.push("-- CROSS JOIN은 의도한 경우에만 유지하고, 가능하면 명시적인 ON 조건으로 바꾸세요.");
  }

  if (issues.some((issue) => issue.id === "functionPredicate")) {
    comments.push("-- 필터 컬럼을 함수로 감싸지 말고, 정규화된 컬럼이나 사전 계산 컬럼을 검토하세요.");
  }

  comments.push("-- 반복 조회 테이블이면 OPTIMIZE/ZORDER 또는 Liquid Clustering을 검토하세요.");

  return `${comments.join("\n")}\n${improved}`;
}

function rewriteSqlServerTop(sql) {
  const match = sql.match(/^\s*select\s+top\s+(\d+)\s+/i);
  if (!match) return sql;

  const limit = match[1];
  const withoutTop = sql.replace(/^\s*select\s+top\s+\d+\s+/i, "SELECT ");

  if (/\blimit\s+\d+\b/i.test(withoutTop)) return withoutTop;
  return withoutTop.replace(/;?\s*$/, `\nLIMIT ${limit};`);
}

function addWhereFilters(sql, filters) {
  const filterText = filters.join("\n  AND ");

  if (/\bwhere\b/i.test(sql)) {
    return sql.replace(/\bwhere\b/i, `WHERE\n  ${filterText}\n  AND`);
  }

  const clauseMatch = sql.match(/\b(group\s+by|having|qualify|order\s+by|limit)\b/i);
  if (!clauseMatch) {
    return sql.replace(/;?\s*$/, `\nWHERE\n  ${filterText};`);
  }

  const before = sql.slice(0, clauseMatch.index).trimEnd().replace(/;$/, "");
  const after = sql.slice(clauseMatch.index).trimStart().replace(/;?\s*$/, ";");

  return `${before}\nWHERE\n  ${filterText}\n${after}`;
}

function rewriteAtTimeZoneQuery(sql) {
  const timezone = sql.match(/\bat\s+time\s+zone\s+(['"][^'"]+['"])/i)?.[1] || "'Asia/Seoul'";
  const expression = sql
    .replace(/^select\s+/i, "")
    .replace(/\bat\s+time\s+zone\s+['"][^'"]+['"]\s*;?$/i, "")
    .trim();

  if (/^current_timestamp(?:\(\))?$/i.test(expression)) {
    return `-- Databricks: AT TIME ZONE 대신 세션 타임존을 설정하세요.\nSET TIME ZONE ${timezone};\n\nSELECT current_timestamp() AS current_timestamp_local;`;
  }

  return `-- Databricks: AT TIME ZONE 대신 명시적 타임존 변환 함수를 사용하세요.\nSELECT from_utc_timestamp(${expression}, ${timezone}) AS converted_timestamp;`;
}

function whyBetter(issues, policy, partitions) {
  const items = [];

  if (issues.some((issue) => issue.category === "syntax")) {
    items.push("Databricks SQL 방언에 맞게 고치면 파서가 일단 쿼리를 읽습니다. 이 기본기가 의외로 중요합니다.");
  }

  if (issues.some((issue) => issue.category === "safety")) {
    items.push("변경/삭제 계열 SQL은 별도 승인 흐름으로 분리해야 사고 반경이 줄어듭니다.");
  }

  if (issues.some((issue) => issue.id === "selectStar")) {
    items.push("필요한 컬럼만 읽으면 스캔 바이트와 네트워크 전송량이 줄어듭니다.");
  }

  if (issues.some((issue) => issue.id === "missingWhere" || issue.id === "missingPartition")) {
    items.push("WHERE와 주요 필터는 Databricks의 파일 스캔 범위와 shuffle 비용을 줄입니다.");
  }

  if (issues.some((issue) => issue.id === "functionPredicate")) {
    items.push("필터 대상 컬럼을 함수로 감싸지 않으면 predicate pushdown과 data skipping 가능성이 높아집니다.");
  }

  if (issues.some((issue) => issue.id === "crossJoin")) {
    items.push("명시적인 조인 조건은 의도하지 않은 row explosion을 막습니다.");
  }

  if (issues.some((issue) => issue.id === "orderWithoutLimit" || issue.id === "databricksNoLimit")) {
    items.push("ORDER BY 또는 탐색 쿼리에 LIMIT을 붙이면 불필요한 정렬/반환 비용을 줄일 수 있습니다.");
  }

  if (issues.some((issue) => issue.id === "unionDistinct")) {
    items.push("중복 제거가 필요 없다면 UNION ALL이 shuffle과 정렬 비용을 덜 부릅니다.");
  }

  if (policy.action === "block") {
    items.push("기본 정책은 실행하지 않음입니다. 실행 금지 판정은 비용 폭주나 데이터 변경 사고를 실행 게이트 전에 멈춥니다.");
  }

  if (partitions.length > 0) {
    items.push("입력한 파티션/필터 컬럼을 WHERE에서 쓰면 data skipping이 일할 기회라도 생깁니다. 기회는 줘야죠.");
  }

  return items.length > 0 ? items : ["큰 문제는 보이지 않습니다. 그래도 EXPLAIN과 실제 스캔량 확인은 예의입니다."];
}

function partitionFilterFor(partition) {
  const normalized = partition.toLowerCase();

  if (/^(dt|ds)$/.test(normalized) || /(date|day|month|ymd)/.test(normalized)) {
    return `${partition} >= DATE '2026-05-01'`;
  }

  if (/(country|region|market|locale)/.test(normalized)) {
    return `${partition} = 'KR'`;
  }

  return `${partition} IS NOT NULL`;
}

function buildReviewText(issues, policy, partitions) {
  if (issues.length === 0) {
    return "Databricks SQL 기준으로 큰 위험 신호는 보이지 않습니다. 물론 실제 데이터 분포가 조용히 다른 이야기를 할 수 있으니 EXPLAIN 확인은 남겨두세요.";
  }

  const syntaxCount = issues.filter((issue) => issue.category === "syntax").length;
  const scanCount = issues.filter((issue) => issue.category === "scan").length;
  const readabilityCount = issues.filter((issue) => issue.category === "readability").length;
  const partitionNote =
    partitions.length > 0
      ? `입력된 파티션/필터 컬럼(${partitions.join(", ")}) 기준으로 pruning 가능성도 봤습니다.`
      : "파티션/필터 컬럼 정보가 없어서 pruning 평가는 보수적으로 봤습니다.";

  return `Databricks SQL 기준으로 문법/방언 ${syntaxCount}건, 스캔 위험 ${scanCount}건, 가독성 ${readabilityCount}건을 감지했습니다. ${partitionNote} 검토 판정은 ${policy.title}입니다. 이 앱은 쿼리를 실행하지 않고, 실행 전 게이트 역할만 합니다. 쿼리는 낭만이 아니라 클러스터 비용과 함께 실행됩니다.`;
}

function renderList(container, items) {
  container.innerHTML = "";
  items.forEach((item) => {
    const li = document.createElement("li");
    li.textContent = item;
    container.appendChild(li);
  });
}

function renderStages(stages) {
  stageList.innerHTML = "";
  stages.forEach((stage) => {
    const li = document.createElement("li");
    li.className = stage.status;
    li.textContent = stage.text;
    stageList.appendChild(li);
  });
}

function renderPolicy(policy) {
  policyBadge.className = `decision-pill ${policy.action}`;
  policyBadge.textContent = policy.title;
  policyText.textContent = policy.reason;
}

function resetOutput() {
  riskBadge.className = "status-pill";
  riskBadge.textContent = "대기 중";
  policyBadge.className = "decision-pill";
  policyBadge.textContent = "대기";
  policyText.textContent = "아직 판단할 쿼리가 없습니다.";
  oneLine.textContent = "빈 쿼리는 빠릅니다. 결과도 없다는 사소한 문제가 있죠.";
  reviewText.textContent = "SQL을 입력하면 Databricks 기준으로 문법, 수정안, 스캔 가드, Delta 최적화 포인트를 확인합니다. 기본 정책은 실행하지 않음입니다.";
  renderList(issueList, ["분석할 SQL이 없습니다."]);
  renderStages([
    { status: "", text: "로컬 정적 검사 대기 중" },
    { status: "", text: "Databricks EXPLAIN 연동 대기 중" },
    { status: "", text: "Genie 수정안 연동 대기 중" },
  ]);
  improvedSql.textContent = "-- SQL을 입력하고 분석을 눌러주세요.";
  renderList(whyList, ["SQL이 없으면 비용도 없습니다. 생산성도 같이 없습니다."]);
}

function analyze() {
  const sql = sqlInput.value;
  const partitions = parsePartitions(partitionsInput.value);

  if (!sql.trim()) {
    resetOutput();
    return;
  }

  const issues = detectIssues(sql, partitions);
  const policy = decidePolicy(issues);
  const risk = riskLevel(policy);

  riskBadge.className = `status-pill ${risk === "high" ? "danger" : risk === "medium" ? "warn" : "good"}`;
  riskBadge.textContent = risk === "high" ? "위험" : risk === "medium" ? "주의" : "양호";

  renderPolicy(policy);
  renderStages(buildStages(issues, policy));

  oneLine.textContent = sarcasmByPolicy[policy.action];
  reviewText.textContent = buildReviewText(issues, policy, partitions);
  renderList(issueList, issues.length ? issues.map((issue) => issue.text) : ["눈에 띄는 위험 신호는 적습니다. 드물게 보는 예의 바른 쿼리입니다."]);
  improvedSql.textContent = createImprovedSql(sql, partitions, issues);
  renderList(whyList, whyBetter(issues, policy, partitions));
}

sampleBtn.addEventListener("click", () => {
  sqlInput.value = sampleSql;
  partitionsInput.value = "event_date, workspace_id";
  analyze();
});

clearBtn.addEventListener("click", () => {
  sqlInput.value = "";
  partitionsInput.value = "";
  resetOutput();
});

analyzeBtn.addEventListener("click", analyze);
copyBtn.addEventListener("click", async () => {
  const text = improvedSql.textContent;

  try {
    await navigator.clipboard.writeText(text);
    copyBtn.textContent = "복사됨";
  } catch {
    copyWithFallback(text);
    copyBtn.textContent = "복사됨";
  }

  window.setTimeout(() => {
    copyBtn.textContent = "복사";
  }, 1200);
});

sqlInput.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
    analyze();
  }
});

function copyWithFallback(text) {
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.left = "-9999px";
  document.body.appendChild(textarea);
  textarea.select();
  document.execCommand("copy");
  document.body.removeChild(textarea);
}

resetOutput();
