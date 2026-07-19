// src/ci.js
// Generates CI/CD pipeline configs for popular platforms.
// `astward generate-ci [platform] [--strict] [--cd] [--docker] [--image=X] [--deploy=CMD]`
// In TTY mode the command asks interactive questions so the output is immediately usable
// with no commented-out sections to edit manually.

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";

// ── Platform registry ──────────────────────────────────────────────────────

const PLATFORMS = {
  github: {
    name: "GitHub Actions",
    detect: (root) => existsSync(join(root, ".github")) || existsSync(join(root, ".github", "workflows")),
    outputFile: ".github/workflows/astward.yml",
    note: "Creates .github/workflows/astward.yml — GitHub runs this on every push and PR",
    build: buildGitHub,
  },
  gitlab: {
    name: "GitLab CI",
    detect: (root) => existsSync(join(root, ".gitlab-ci.yml")),
    outputFile: ".gitlab-ci.yml",
    note: "Creates .gitlab-ci.yml — GitLab CI runs this on every push",
    build: buildGitLab,
  },
  circle: {
    name: "CircleCI",
    detect: (root) => existsSync(join(root, ".circleci")) || existsSync(join(root, ".circleci", "config.yml")),
    outputFile: ".circleci/config.yml",
    note: "Creates .circleci/config.yml — CircleCI runs this on every push",
    build: buildCircle,
  },
  azure: {
    name: "Azure DevOps Pipelines",
    detect: (root) => existsSync(join(root, "azure-pipelines.yml")) || existsSync(join(root, ".azure")),
    outputFile: "azure-pipelines.yml",
    note: "Creates azure-pipelines.yml — Azure DevOps runs this on every push",
    build: buildAzure,
  },
  bitbucket: {
    name: "Bitbucket Pipelines",
    detect: (root) => existsSync(join(root, "bitbucket-pipelines.yml")),
    outputFile: "bitbucket-pipelines.yml",
    note: "Creates bitbucket-pipelines.yml — Bitbucket runs this on every push",
    build: buildBitbucket,
  },
  jenkins: {
    name: "Jenkins (Declarative Pipeline)",
    detect: (root) => existsSync(join(root, "Jenkinsfile")),
    outputFile: "Jenkinsfile",
    note: "Creates a Jenkinsfile — Jenkins runs stages in order; scan failure stops deploy",
    build: buildJenkins,
  },
  generic: {
    name: "Generic shell script",
    detect: () => false,
    outputFile: "astward-pipeline.sh",
    note: "Creates a shell script — works with any CI system that can run shell commands",
    build: buildGeneric,
  },
};

export const PLATFORM_KEYS = Object.keys(PLATFORMS);
export const PLATFORM_NAMES = Object.fromEntries(PLATFORM_KEYS.map((k) => [k, PLATFORMS[k].name]));

export function detectPlatform(root) {
  return PLATFORM_KEYS.filter((k) => PLATFORMS[k].detect(root));
}

export function getTemplate(platform, opts = {}) {
  const p = PLATFORMS[platform];
  if (!p) return null;
  return {
    name: p.name,
    outputFile: p.outputFile,
    note: p.note,
    content: p.build(opts),
  };
}

export function writeTemplate(root, platform, opts = {}) {
  const tpl = getTemplate(platform, opts);
  if (!tpl) return null;
  const outPath = join(root, tpl.outputFile);
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, tpl.content);
  return tpl.outputFile;
}

// ── Shared helpers ─────────────────────────────────────────────────────────

function scanCmd(strict) {
  return strict ? "astward scan --strict --ci" : "astward scan --ci";
}

// ── GitHub Actions ─────────────────────────────────────────────────────────

function buildGitHub({ strict = false, cdMode = false, deployCommand = "", useDocker = false, imageName = "" } = {}) {
  const cmd = scanCmd(strict);
  const img = imageName || "myapp";
  const deploy = deployCommand || 'echo "Add your deploy command here"';

  const lines = [
    "name: Astward Security Scan",
    "",
    "on:",
    "  push:",
    "  pull_request:",
    "",
    "jobs:",
    "",
    "  # Security gate — scans every committed file for secrets and vulnerabilities.",
    "  # Exits 1 if anything is found. The deploy job below only runs when this passes.",
    "  astward:",
    "    name: Security Scan",
    "    runs-on: ubuntu-latest",
    "    permissions:",
    "      security-events: write",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "",
    "      - uses: actions/setup-node@v4",
    "        with:",
    '          node-version: "20"',
    "",
    "      - name: Install Astward",
    "        run: npm install -g @vivelytech/astward",
    "",
    "      - name: Scan for secrets and vulnerabilities",
    `        run: ${cmd}`,
    "",
    "      - name: Generate SARIF report",
    "        if: always()",
    "        run: astward scan --sarif > astward.sarif || true",
    "",
    "      - name: Upload to GitHub Security tab",
    "        if: always()",
    "        uses: github/codeql-action/upload-sarif@v3",
    "        with:",
    "          sarif_file: astward.sarif",
  ];

  if (cdMode) {
    lines.push(
      "",
      "  # Blue-green deploy — only runs when the security scan above passes.",
      "  # 'needs: astward' is the gate: if the scan exits 1 this job is skipped,",
      "  # your green environment never gets updated, and blue stays live.",
      "  deploy-green:",
      "    name: Deploy to Green",
      "    needs: astward",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4",
    );

    if (useDocker) {
      lines.push(
        "",
        "      - name: Build Docker image",
        `        run: docker build -t ${img}:\${{ github.sha }} .`,
        "",
        "      - name: Scan container image for CVEs",
        "        uses: aquasecurity/trivy-action@master",
        "        with:",
        `          image-ref: '${img}:\${{ github.sha }}'`,
        "          exit-code: '1'",
        "          severity: 'HIGH,CRITICAL'",
      );
    }

    lines.push(
      "",
      "      - name: Deploy to green environment",
      `        run: ${deploy}`,
    );

    if (useDocker) {
      lines.push(
        "",
        "      - name: Switch traffic to green",
        "        run: |",
        "          # Point your load balancer / ingress / DNS at the new green container",
        '          echo "Traffic switched to green"',
      );
    }
  }

  return lines.join("\n") + "\n";
}

// ── GitLab CI ──────────────────────────────────────────────────────────────

function buildGitLab({ strict = false, cdMode = false, deployCommand = "", useDocker = false, imageName = "" } = {}) {
  const cmd = scanCmd(strict);
  const img = imageName || "myapp";
  const deploy = deployCommand || 'echo "Add your deploy command here"';

  const lines = [
    "image: node:20",
    "",
    "stages:",
    "  - security",
  ];

  if (cdMode) lines.push("  - deploy");

  lines.push(
    "",
    "# Security gate — exits 1 on findings; the deploy stage is skipped when this fails.",
    "astward-scan:",
    "  stage: security",
    "  script:",
    "    - npm install -g @vivelytech/astward",
    `    - ${cmd}`,
    "  after_script:",
    "    - astward scan --sarif > astward.sarif || true",
    "  artifacts:",
    "    when: always",
    "    paths:",
    "      - astward.sarif",
    "    expire_in: 30 days",
  );

  if (cdMode) {
    lines.push(
      "",
      "# Blue-green deploy — 'needs' creates a hard dependency on the scan passing.",
      "deploy-green:",
      "  stage: deploy",
      "  needs: [astward-scan]",
      "  script:",
    );

    if (useDocker) {
      lines.push(
        `    - docker build -t ${img}:$CI_COMMIT_SHA .`,
        `    - docker run --rm aquasec/trivy image --exit-code 1 --severity HIGH,CRITICAL ${img}:$CI_COMMIT_SHA`,
      );
    }

    lines.push(`    - ${deploy}`);

    if (useDocker) {
      lines.push('    - echo "Traffic switched to green — update load balancer / ingress above"');
    }
  }

  return lines.join("\n") + "\n";
}

// ── CircleCI ───────────────────────────────────────────────────────────────

function buildCircle({ strict = false, cdMode = false, deployCommand = "", useDocker = false, imageName = "" } = {}) {
  const cmd = scanCmd(strict);
  const img = imageName || "myapp";
  const deploy = deployCommand || 'echo "Add your deploy command here"';

  const lines = [
    "version: 2.1",
    "",
    "jobs:",
    "  astward-scan:",
    "    docker:",
    "      - image: cimg/node:20.0",
    "    steps:",
    "      - checkout",
    "      - run:",
    "          name: Install Astward",
    "          command: npm install -g @vivelytech/astward",
    "      - run:",
    "          name: Scan for secrets and vulnerabilities",
    `          command: ${cmd}`,
    "      - run:",
    "          name: Generate SARIF report",
    "          when: always",
    "          command: astward scan --sarif > astward.sarif || true",
    "      - store_artifacts:",
    "          path: astward.sarif",
  ];

  if (cdMode) {
    lines.push(
      "",
      "  deploy-green:",
      "    docker:",
      "      - image: cimg/base:stable",
      "    steps:",
      "      - checkout",
    );

    if (useDocker) {
      lines.push(
        "      - run:",
        "          name: Build Docker image",
        `          command: docker build -t ${img}:\${CIRCLE_SHA1} .`,
        "      - run:",
        "          name: Scan container image for CVEs",
        "          command: |",
        "            curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin",
        `            trivy image --exit-code 1 --severity HIGH,CRITICAL ${img}:\${CIRCLE_SHA1}`,
      );
    }

    lines.push(
      "      - run:",
      "          name: Deploy to green environment",
      `          command: ${deploy}`,
    );

    if (useDocker) {
      lines.push(
        "      - run:",
        "          name: Switch traffic to green",
        '          command: echo "Update your load balancer / ingress here"',
      );
    }
  }

  lines.push("", "workflows:", "  security-and-deploy:", "    jobs:", "      - astward-scan");

  if (cdMode) {
    lines.push(
      "      - deploy-green:",
      "          requires:",
      "            - astward-scan",
    );
  }

  return lines.join("\n") + "\n";
}

// ── Azure DevOps ───────────────────────────────────────────────────────────

function buildAzure({ strict = false, cdMode = false, deployCommand = "", useDocker = false, imageName = "" } = {}) {
  const cmd = scanCmd(strict);
  const img = imageName || "myapp";
  const deploy = deployCommand || 'echo "Add your deploy command here"';

  const lines = [
    "trigger:",
    "  - main",
    "  - master",
    "",
    "stages:",
    "  - stage: SecurityScan",
    "    displayName: Security Scan",
    "    jobs:",
    "      - job: AstwardScan",
    "        displayName: Astward Scan",
    "        pool:",
    "          vmImage: ubuntu-latest",
    "        steps:",
    "          - task: NodeTool@0",
    "            inputs:",
    "              versionSpec: '20.x'",
    "          - script: npm install -g @vivelytech/astward",
    "            displayName: Install Astward",
    `          - script: ${cmd}`,
    "            displayName: Scan for secrets and vulnerabilities",
    "          - script: astward scan --sarif > astward.sarif || true",
    "            displayName: Generate SARIF report",
    "            condition: always()",
    "          - task: PublishBuildArtifacts@1",
    "            inputs:",
    "              pathToPublish: astward.sarif",
    "              artifactName: astward-sarif",
    "            condition: always()",
  ];

  if (cdMode) {
    lines.push(
      "",
      "  - stage: DeployGreen",
      "    displayName: Deploy to Green",
      "    dependsOn: SecurityScan",
      "    jobs:",
      "      - deployment: DeployGreen",
      "        displayName: Deploy to Green Environment",
      "        pool:",
      "          vmImage: ubuntu-latest",
      "        environment: green",
      "        strategy:",
      "          runOnce:",
      "            deploy:",
      "              steps:",
    );

    if (useDocker) {
      lines.push(
        `                - script: docker build -t ${img}:$(Build.BuildId) .`,
        "                  displayName: Build Docker image",
        "                - script: |",
        "                    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin",
        `                    trivy image --exit-code 1 --severity HIGH,CRITICAL ${img}:$(Build.BuildId)`,
        "                  displayName: Scan container image for CVEs",
      );
    }

    lines.push(
      `                - script: ${deploy}`,
      "                  displayName: Deploy to green environment",
    );

    if (useDocker) {
      lines.push(
        '                - script: echo "Update your load balancer / ingress here"',
        "                  displayName: Switch traffic to green",
      );
    }
  }

  return lines.join("\n") + "\n";
}

// ── Bitbucket Pipelines ────────────────────────────────────────────────────

function buildBitbucket({ strict = false, cdMode = false, deployCommand = "", useDocker = false, imageName = "" } = {}) {
  const cmd = scanCmd(strict);
  const img = imageName || "myapp";
  const deploy = deployCommand || 'echo "Add your deploy command here"';

  const lines = [
    "image: node:20",
    "",
    "pipelines:",
    "  default:",
    "    - step:",
    "        name: Security Scan",
    "        script:",
    "          - npm install -g @vivelytech/astward",
    `          - ${cmd}`,
    "          - astward scan --sarif > astward.sarif || true",
    "        artifacts:",
    "          - astward.sarif",
  ];

  if (cdMode) {
    lines.push(
      "",
      "    # Blue-green deploy — Bitbucket steps run sequentially.",
      "    # If the scan step above fails (exit 1), this step never runs.",
      "    - step:",
      "        name: Deploy to Green",
      "        script:",
    );

    if (useDocker) {
      lines.push(
        `          - docker build -t ${img}:$BITBUCKET_COMMIT .`,
        "          - pipe: aquasecurity/trivy-pipe:0.7.0",
        "            variables:",
        `              IMAGE_REF: '${img}:$BITBUCKET_COMMIT'`,
        "              EXIT_CODE: '1'",
        "              SEVERITY: 'HIGH,CRITICAL'",
      );
    }

    lines.push(`          - ${deploy}`);

    if (useDocker) {
      lines.push('          - echo "Update your load balancer / ingress / DNS here"');
    }
  }

  return lines.join("\n") + "\n";
}

// ── Jenkins ────────────────────────────────────────────────────────────────

function buildJenkins({ strict = false, cdMode = false, deployCommand = "", useDocker = false, imageName = "" } = {}) {
  const cmd = scanCmd(strict);
  const img = imageName || "myapp";
  const deploy = deployCommand || 'echo "Add your deploy command here"';

  const lines = [
    "pipeline {",
    "  agent any",
    "",
    "  stages {",
    "    // Security gate — Jenkins stages run sequentially.",
    "    // If this stage fails, the pipeline stops and Deploy never runs.",
    "    stage('Security Scan') {",
    "      steps {",
    "        sh 'npm install -g @vivelytech/astward'",
    `        sh '${cmd}'`,
    "      }",
    "      post {",
    "        always {",
    "          sh 'astward scan --sarif > astward.sarif || true'",
    "          archiveArtifacts artifacts: 'astward.sarif', allowEmptyArchive: true",
    "        }",
    "      }",
    "    }",
  ];

  if (cdMode) {
    lines.push(
      "",
      "    // Blue-green deploy — only reached when the scan above passes.",
      "    stage('Deploy to Green') {",
      "      steps {",
    );

    if (useDocker) {
      lines.push(
        `        sh 'docker build -t ${img}:\${GIT_COMMIT} .'`,
        "        sh '''",
        "          curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin",
        `          trivy image --exit-code 1 --severity HIGH,CRITICAL ${img}:\${GIT_COMMIT}`,
        "        '''",
      );
    }

    lines.push(`        sh '${deploy}'`);

    if (useDocker) {
      lines.push("        sh 'echo \"Update your load balancer / ingress here\"'");
    }

    lines.push("      }", "    }");
  }

  lines.push("  }", "}");

  return lines.join("\n") + "\n";
}

// ── Generic shell ──────────────────────────────────────────────────────────

function buildGeneric({ strict = false, cdMode = false, deployCommand = "", useDocker = false, imageName = "" } = {}) {
  const cmd = scanCmd(strict);
  const img = imageName || "myapp";
  const deploy = deployCommand || 'echo "Add your deploy command here"';

  const lines = [
    "#!/bin/sh",
    "set -e   # stop immediately on any failure",
    "",
    "# ── Security gate ────────────────────────────────────────────────────────────",
    "# If astward finds secrets or vulnerabilities it exits 1.",
    "# set -e ensures the rest of this script never runs.",
    cmd,
  ];

  if (cdMode) {
    lines.push(
      "",
      "# ── Blue-green deploy ────────────────────────────────────────────────────────",
      "# Only reached when the scan above exits 0 (clean).",
    );

    if (useDocker) {
      lines.push(
        "",
        "# Build and scan the container image before deploying",
        `docker build -t ${img}:$(git rev-parse --short HEAD) .`,
        "curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin",
        `trivy image --exit-code 1 --severity HIGH,CRITICAL ${img}:$(git rev-parse --short HEAD)`,
      );
    }

    lines.push("", "# Deploy to the green environment", deploy);

    if (useDocker) {
      lines.push(
        "",
        "# Switch traffic from blue to green",
        "# Update your load balancer, ingress, or DNS record here",
        'echo "Traffic switched to green"',
      );
    }
  }

  return lines.join("\n") + "\n";
}
