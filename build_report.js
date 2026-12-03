// Builds report/Module5_Mid_Project_Report.docx from results/ and figures/.
// Table values are read from results/*.json so the report always matches the code.
//   node report/build_report.js
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, ImageRun, Table, TableRow, TableCell, AlignmentType,
  WidthType, ShadingType, BorderStyle, HeadingLevel, LevelFormat, Footer, PageNumber,
} = require("docx");

const ROOT = path.resolve(__dirname, "..");
const M = JSON.parse(fs.readFileSync(path.join(ROOT, "results/metrics_summary.json")));
const LOG = JSON.parse(fs.readFileSync(path.join(ROOT, "data/processed/prep_log.json")));
const RF = JSON.parse(fs.readFileSync(path.join(ROOT, "results/classical_ml_summary.json")));
const f2 = (x) => (x === undefined || x === null ? "–" : Number(x).toFixed(2));
const ci = (a) => (a ? `${a[0].toFixed(2)}–${a[1].toFixed(2)}` : "");
const n = (x) => Number(x).toLocaleString("en-US");

const FONT = "Arial";
const W = 9360; // content width (US Letter, 1" margins)

const p = (text, opts = {}) => new Paragraph({
  spacing: { after: 120, line: 276 }, ...opts.para,
  children: (Array.isArray(text) ? text : [text]).map((t) =>
    typeof t === "string" ? new TextRun({ text: t, font: FONT, size: 22, ...opts.run }) : t),
});
const b = (t) => new TextRun({ text: t, bold: true, font: FONT, size: 22 });
const t = (s) => new TextRun({ text: s, font: FONT, size: 22 });
const code = (s) => new TextRun({ text: s, font: "Consolas", size: 19 });
const h1 = (s) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(s)] });
const bullet = (runs) => new Paragraph({ numbering: { reference: "bul", level: 0 }, spacing: { after: 60, line: 264 },
  children: (Array.isArray(runs) ? runs : [runs]).map((r) => (typeof r === "string" ? t(r) : r)) });
const caption = (s) => new Paragraph({ spacing: { before: 60, after: 200 }, alignment: AlignmentType.LEFT,
  children: [new TextRun({ text: s, italics: true, font: FONT, size: 18, color: "555555" })] });
function fig(file, widthIn) {
  const buf = fs.readFileSync(path.join(ROOT, "figures", file));
  const w = buf.readUInt32BE(16), h = buf.readUInt32BE(20);
  const px = widthIn * 96;
  return new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 0 }, keepNext: true,
    children: [new ImageRun({ type: "png", data: buf, transformation: { width: px, height: px * h / w } })] });
}
const border = { style: BorderStyle.SINGLE, size: 4, color: "BFBFBF" };
const borders = { top: border, bottom: border, left: border, right: border };
function table(widths, rows, { header = true, size = 18 } = {}) {
  return new Table({
    width: { size: widths.reduce((a, c) => a + c, 0), type: WidthType.DXA }, columnWidths: widths,
    rows: rows.map((r, i) => new TableRow({
      tableHeader: header && i === 0, cantSplit: true,
      children: r.map((c, j) => new TableCell({
        borders, width: { size: widths[j], type: WidthType.DXA },
        margins: { top: 50, bottom: 50, left: 90, right: 90 },
        shading: header && i === 0 ? { fill: "E8F1FC", type: ShadingType.CLEAR, color: "auto" } : undefined,
        children: String(c).split("\n").map((line) => new Paragraph({ children: [new TextRun({
          text: line, font: j === 99 ? "Consolas" : FONT, size, bold: header && i === 0 })] })),
      })),
    })),
  });
}

const B = M.baseline, A = M.agent, NC = M.agent_no_check, R = M.rf_alert19, MJ = M.majority_class;
const mc = M.mcnemar_baseline_vs_agent;

const children = [
  new Paragraph({ heading: HeadingLevel.TITLE, children: [new TextRun("Agentic AI for Cybersecurity Alert Investigation and MITRE ATT&CK Mapping")] }),
  p([t("Module 5 Mid-Project Report  ·  Cameren Downs (individual)  ·  Code, data splits, raw model outputs and figures: GitHub repository "), b("cdown013/Project-")]),

  h1("1. Title and Team"),
  p("Title, research question and team (individual) are unchanged since the Proposal. Four decisions changed or became concrete:"),
  bullet([b("Model named and frozen: "), t("Qwen2.5-3B-Instruct (Q4_K_M GGUF), run locally with llama.cpp (llama-cpp-python 0.3.38) on a 2-core CPU. This is a pivot from the 7B candidate: even the 3B model needs 43 s (baseline) to 85 s (agent) per alert on this CPU, about 4 hours for the 200 pilot runs.")]),
  bullet([b("Scope: "), t(`seven families (BENIGN, DoS, DDoS, PortScan, BruteForce, WebAttack, Bot). Infiltration (${LOG.excluded_labels.Infiltration} flows) and Heartbleed (${LOG.excluded_labels.Heartbleed} flows) were dropped because they are too rare to stratify.`)]),
  bullet([b("Added references: "), t("a random forest trained on the same features, plus a majority-class floor, so the LLM numbers have context.")]),
  bullet([b("Ablation pulled forward: "), t("the agent's pre-check draft is logged, so an “agent without self-check” ablation comes for free.")]),

  h1("2. What I Have Built"),
  p([b("Data. "), t(`All eight CICIDS2017 MachineLearningCSV files (${n(LOG.rows_loaded)} flows) are loaded. I dropped NaN/infinite rows (${n(LOG.rows_dropped_nan_or_inf)}), negative durations (${n(LOG.rows_dropped_negative_duration)}), the excluded labels and exact duplicates (${n(LOG.rows_dropped_duplicates)}), leaving ${n(LOG.rows_clean)} flows. Each family is split 70/30 into reference and test partitions (seed 42). `), b("The frozen pilot"), t(` is 100 test flows: 28 BENIGN plus 12 from each attack family. Its record list is fixed by a SHA-256 hash that a unit test checks.`)]),
  p([b("Alert representation (same input for both systems). "), t("Destination port plus 19 flow features, each tagged very_low…very_high by its percentile among benign reference flows only. Labels, capture day and file name never enter the prompt; a pytest suite checks for leakage.")]),
  p([b("Baseline. "), t("One LLM call: system prompt with neutral family definitions + alert → JSON {classification, attack_family, attack_technique, confidence, evidence[feature, level], explanation}. Settings: temperature 0, seed 42, ≤220 output tokens. Decoding is constrained by a JSON schema, and the resulting parse failures (0 of 100) are logged.")]),
  p([b("Agent (runs end to end). "), t("Same model, same alert, same output schema, in a ReAct-style loop (Yao et al., 2023): (1) an inspect_features tool ranks anomalies and derives service and payload facts; (2) the LLM proposes 2–3 candidate families plus search terms; (3) an attack_lookup tool retrieves passages from MITRE ATT&CK v20.1 STIX 2.1 (706 techniques, TF-IDF); (4) the LLM decides and cites evidence; (5) an evidence_check tool verifies every claim against the alert and checks that the technique matches the chosen family. If the check fails, one revision call receives the problems.")]),
  p([b("Evaluation. "), t("Accuracy and macro F1 over 7 families (bootstrap 95% CIs), benign false-positive rate, ATT&CK mapping accuracy against a documented family→technique rubric, groundedness (share of evidence claims present in the alert at the claimed level), calibration (ECE), latency and tokens; exact McNemar test for baseline vs. agent.")]),
  fig("fig1_pipeline.png", 6.3),
  caption("Figure 1. Pipeline. Both LLM paths receive identical alert text and use the same model and output schema; only the tools and steps differ."),

  h1("3. Results So Far"),
    table([2350, 1250, 1250, 1000, 1100, 1210, 1200], [
    ["System", "Accuracy\n(95% CI)", "Macro F1\n(95% CI)", "Benign FPR", "ATT&CK\nmapping", "Grounded-\nness", "Latency /\nalert"],
    ["Majority class (BENIGN)", f2(MJ.accuracy), f2(MJ.macro_f1), f2(MJ.false_positive_rate), "–", "–", "–"],
    ["LLM baseline (1 call)", `${f2(B.accuracy)} (${ci(B.accuracy_ci95)})`, `${f2(B.macro_f1)} (${ci(B.macro_f1_ci95)})`, f2(B.false_positive_rate), f2(B.attack_mapping_accuracy), f2(B.groundedness_mean), `${B.latency_s_mean.toFixed(1)} s`],
    [`LLM agent (${A.llm_calls_mean.toFixed(2)} calls)`, `${f2(A.accuracy)} (${ci(A.accuracy_ci95)})`, `${f2(A.macro_f1)} (${ci(A.macro_f1_ci95)})`, f2(A.false_positive_rate), f2(A.attack_mapping_accuracy), f2(A.groundedness_mean), `${A.latency_s_mean.toFixed(1)} s`],
    ["Agent w/o self-check", f2(NC.accuracy), f2(NC.macro_f1), f2(NC.false_positive_rate), f2(NC.attack_mapping_accuracy), f2(NC.groundedness_mean), `${NC.latency_s_mean.toFixed(1)} s`],
    ["Random forest (same 19 features)", f2(R.accuracy), f2(R.macro_f1), f2(R.false_positive_rate), "–", "–", "<1 ms"],
  ]),
  caption(`Table 1. Frozen 100-record pilot. Groundedness checks only whether cited features exist at the claimed level. On the full ${n(RF.rf_alert19.test_pool_rows)}-flow test pool the random forest reaches macro F1 = ${RF.rf_alert19.test_pool_macro_f1.toFixed(3)}.`),
  p([t(`Neither LLM system beats the always-BENIGN floor on accuracy. Both over-escalate: the baseline flags ${Math.round(B.false_positive_rate * 28)} of 28 benign alerts and the agent flags all 28, while reporting mean confidence of ${f2(B.mean_confidence)} and ${f2(A.mean_confidence)} (ECE ${f2(B.ece)} and ${f2(A.ece)}). The difference between the two is not significant (McNemar p = ${mc.p_value_exact.toFixed(2)}; the agent fixed ${mc.a_wrong_b_right} alerts and broke ${mc.a_right_b_wrong}). Tool use helped only where the destination port names the service: BruteForce F1 rose from 0.15 to 0.38, and ATT&CK mapping on malicious alerts rose from ${f2(B.attack_mapping_accuracy_malicious)} to ${f2(A.attack_mapping_accuracy_malicious)}.`)]),
  fig("fig4_confusion_matrices.png", 6.5),
  caption("Figure 2. Confusion matrices. Both LLM systems collapse onto WebAttack and Bot. The agent never predicts BENIGN or DDoS; the random forest is perfect on this pilot."),
  fig("fig11_agent_candidate_recall.png", 5.6),
  caption("Figure 3. Agent diagnosis. Across 99 parsed step-1 hypothesis lists, Bot was proposed 91 times, BENIGN 3 times and DDoS never. A family that is not proposed is never chosen."),
  p([b("Qualitative evidence (new examples, all from the frozen run). "), t("Table 2: the cited evidence is almost always correct; the reasoning built on it often is not.")]),
  table([1250, 3000, 5110], [
    ["Alert (truth)", "Baseline → Agent", "What it shows"],
    ["A003\n(FTP-Patator)", "Bot / T1105 →\nBruteForce / T1110 (correct)", "Inspection named port 21 as FTP, the agent proposed BruteForce, and retrieval returned T1110 Brute Force. This is the case where tool use clearly helped."],
    ["A040\n(BENIGN)", "BENIGN (correct) →\nPortScan / T1046", "The agent's evidence was four features, three of them “typical”, all at the correct level, yet it concluded a port scan. Its claims were grounded but did not support the verdict."],
    ["A005\n(DDoS)", "DoS → Bot / T1071", "The draft paired the Bot family with T1498.001 (network flood). The evidence check caught the mismatch, and the revision changed only the technique, so the answer became consistent but stayed wrong."],
  ]),
  caption("Table 2. Side-by-side outputs. Full alert text and agent traces: results/qualitative_examples.md."),

  h1("4. Gap Analysis"),
  p([b("Timeline. "), t("The Proposal's Module 5 milestone was preliminary baseline results plus a working agent prototype. Both are now complete on the frozen split, along with one Module 6 ablation. My previous Module 5 submission was about one module behind: no split was scored and the agent had not run. This revision closes that gap. Still outstanding: the retrieval ablation, the manual groundedness review (0 of the planned 20 outputs) and any larger-model comparison.")]),
  p([b("Proposal assumptions that turned out wrong.")]),
  bullet([b("“A flow summary is enough for an LLM to classify.” "), t("At 3B it is not: the LLM is below the majority floor while a random forest on the same features is perfect, matching Daniel et al. (2025). Known CICIDS2017 flow-extraction artifacts (Engelen et al., 2021) likely flatter the random forest.")]),
  bullet([b("“More steps and tools will improve accuracy.” "), t("The hypothesis step drifts toward attack families (Figure 3). The retrieved ATT&CK text describes only attacks, which pushes the model further toward escalation, so the agent's benign FPR rose from 0.82 to 1.00.")]),
  bullet([b("“Groundedness can be scored automatically.” "), t("My automatic check saturates at 97–100% because schema-constrained output just copies levels from the alert. It measures whether a feature is cited correctly, not whether the evidence supports the verdict (A040). A support rubric is needed.")]),
  bullet([b("“A self-check fixes hallucinations.” "), t(`The self-check fired on ${Math.round(A.revised_share * 100)}% of alerts. It fixed 29 technique/family mismatches but changed no verdict, so the no-check ablation has identical accuracy.`)]),
  p([b("Harder than expected. "), t("CPU inference took ~4 hours for 200 runs; a cloud restart interrupted the agent at alert 73 (it resumed from its log). One step-1 call hit the 60-token cap and used default candidates.")]),

  h1("5. Revised Plan for Modules 6, 7 and 8"),
  table([1000, 2400, 5960], [
    ["Module", "Milestone", "Deliverable by the end of the module"],
    ["6", "Fix the agent and run full evaluation", "Always include BENIGN as a candidate and add a “how typical is this flow” tool. Add a hybrid variant that calls the random forest as a tool and lets the LLM explain the prediction and map it to ATT&CK. Run the retrieval ablation. Draw a second, untouched 100-record confirmation split so prompt changes are not tuned to the pilot, and report all variants on both splits."],
    ["7", "Draft Report", "Manually review 40 outputs (20 baseline, 20 agent) with a two-part rubric (claim correct? claim supports verdict?). Write up the error analysis, all tables and figures, methods, limitations (including CICIDS2017 artifacts) and a reproducibility appendix. If a GPU is available, run Qwen2.5-7B once on the confirmation split."],
    ["8", "Final Report", "Rerun the frozen protocol end to end with run_all.sh, finalize the report and recorded presentation, and archive code, prompts, configuration and derived data in the repository."],
  ]),
  caption("Table 3. Revised schedule anchored to the fixed Module 7 Draft and Module 8 Final reports."),

  h1("6. Updated Risks and Mitigations"),
  p([b("Carried forward from the Proposal (updated):")]),
  bullet([b("Compute and token cost: "), t("now measured at 43 s (baseline) and 85 s (agent) per alert on CPU, so I will cap each run at 2 × 100 alerts and use a free GPU notebook for any 7B run.")]),
  bullet([b("Class imbalance: "), t("I will keep the stratified pilot and macro metrics and always report the majority-class floor next to accuracy.")]),
  bullet([b("Ambiguous ATT&CK ground truth: "), t("I will keep the documented family→technique rubric (src/attack_kb.py) and report mapping accuracy separately for malicious alerts.")]),
  bullet([b("Hallucinated evidence: "), t("cited features are now ~100% grounded, so the risk has moved to unsupported reasoning, which the Module 7 support rubric will score.")]),
  bullet([b("Scope expansion: "), t("binary and family classification stay required, and technique mapping stays secondary.")]),
  p([b("New risks:")]),
  bullet([b("Prompt overfitting to the pilot: "), t("all Module 6 changes will be judged on an untouched confirmation split.")]),
  bullet([b("The LLM may never match classical ML: "), t("I will reframe the contribution as a hybrid in which the classifier decides and the agent explains, and report the negative result openly.")]),
  bullet([b("Dataset artifacts inflate classical scores: "), t("I will cite known CICIDS2017 issues and report per-family test-pool results instead of claiming real-world performance.")]),

  h1("References"),
  ...[
    "Daniel, N., et al. (2025). Labeling network intrusion detection system rules with MITRE ATT&CK techniques: Machine learning vs. large language models. Big Data and Cognitive Computing, 9(2), 23.",
    "Engelen, G., Rimmer, V., & Joosen, W. (2021). Troubleshooting an intrusion detection dataset: The CICIDS2017 case study. IEEE Security and Privacy Workshops, 7–12. https://doi.org/10.1109/SPW53761.2021.00009",
    "MITRE. (2026). ATT&CK STIX 2.1 data, Enterprise v20.1. https://github.com/mitre-attack/attack-stix-data",
    "Nguyen, H. C., Tariq, S., Chhetri, M. B., & Vo, B. Q. (2025). Towards effective identification of attack techniques in cyber threat intelligence reports using large language models. The Web Conference 2025.",
    "Qwen Team. (2024). Qwen2.5 technical report. arXiv:2412.15115.",
    "Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward generating a new intrusion detection dataset and intrusion traffic characterization. ICISSP 2018, 108–116.",
    "Yao, S., et al. (2023). ReAct: Synergizing reasoning and acting in language models. ICLR 2023.",
  ].map((r) => new Paragraph({ spacing: { after: 80 }, indent: { left: 360, hanging: 360 },
    children: [new TextRun({ text: r, font: FONT, size: 19 })] })),
];

const doc = new Document({
  creator: "Cameren Downs", title: "Module 5 Mid-Project Report",
  styles: {
    default: { document: { run: { font: FONT, size: 22 } } },
    paragraphStyles: [
      { id: "Title", name: "Title", basedOn: "Normal", run: { font: FONT, size: 32, bold: true, color: "1B3A5C" },
        paragraph: { spacing: { before: 0, after: 120 }, keepNext: true } },
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: 26, bold: true, color: "1B3A5C" },
        paragraph: { spacing: { before: 240, after: 100 }, keepNext: true, outlineLevel: 0 } },
    ],
  },
  numbering: { config: [{ reference: "bul", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•",
    alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] }] },
  sections: [{
    properties: { page: { size: { width: 12240, height: 15840 }, margin: { top: 1440, bottom: 1300, left: 1440, right: 1440 } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
      children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 18, color: "777777" })] })] }) },
    children,
  }],
});
Packer.toBuffer(doc).then((buf) => {
  fs.writeFileSync(path.join(ROOT, "report/Module5_Mid_Project_Report.docx"), buf);
  console.log("written");
});
