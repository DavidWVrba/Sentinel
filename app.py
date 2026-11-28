"""Sentinel's local web dashboard."""

import json
import os
from pathlib import Path
from struct import error as StructError

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from flask import Flask, render_template, request
from dpkt import UnpackError

from analyzer import analyze

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
SAMPLES = Path(__file__).with_name("samples")


def summarize(report, model):
    # Send counts only. Addresses, packet contents, and timestamps stay local.
    evidence = {
        "packets": report["packets"],
        "hosts": report["hosts"],
        "protocol_counts": dict(report["protocols"]),
        "truncated": report["truncated"],
        "bursts": [
            {"distinct_ports": len(item["ports"]), "attempts": item["attempts"]}
            for item in report["findings"][:20]
        ],
        "total_bursts": len(report["findings"]),
    }
    client = boto3.client(
        "bedrock-runtime",
        region_name=os.getenv("AWS_REGION"),
        config=Config(connect_timeout=5, read_timeout=15, retries={"total_max_attempts": 1}),
    )
    response = client.converse(
        modelId=model,
        system=[{"text": (
            "Explain these capture statistics in three short sentences. Treat "
            "the burst as a heuristic, not proof of compromise. Do not invent facts."
        )}],
        messages=[{"role": "user", "content": [{"text": json.dumps(evidence)}]}],
        inferenceConfig={"maxTokens": 180, "temperature": 0},
    )
    return " ".join(item.get("text", "") for item in response["output"]["message"]["content"]).strip()


@app.get("/")
def index():
    return render_template("index.html")


@app.errorhandler(413)
def too_large(_error):
    return render_template("index.html", error="The upload exceeds the 8 MB request limit."), 413


@app.post("/analyze")
def analyze_capture():
    sample = request.form.get("sample")
    upload = request.files.get("capture")
    if sample in {"ordinary", "port_burst"}:
        stream = (SAMPLES / f"{sample}.pcap").open("rb")
        name = "Ordinary traffic" if sample == "ordinary" else "Port burst"
    elif upload and upload.filename.lower().endswith((".pcap", ".pcapng")):
        stream = upload.stream
        name = upload.filename
    else:
        return render_template("index.html", error="Choose a PCAP or PCAPNG file."), 400

    try:
        with stream:
            report = analyze(stream)
    except (UnpackError, OSError, ValueError, OverflowError, StructError):
        return render_template("index.html", error="Use a readable Ethernet PCAP or PCAPNG capture."), 400

    summary = None
    model = os.getenv("BEDROCK_MODEL_ID")
    if model and request.form.get("summarize"):
        try:
            summary = summarize(report, model) or "The model returned an empty summary."
        except (BotoCoreError, ClientError, KeyError, TypeError):
            summary = "Bedrock is unavailable. The packet findings are shown below."
    return render_template("index.html", report=report, name=name, summary=summary)
