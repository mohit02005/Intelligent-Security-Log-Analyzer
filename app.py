from flask import Flask, render_template, request, send_file
from pathlib import Path
from tempfile import NamedTemporaryFile
from analyzer import analyze_logs, create_report

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_LOG = BASE_DIR / "data" / "sample_auth.log"
UPLOAD_DIR = BASE_DIR / "uploads"
REPORT_DIR = BASE_DIR / "reports"
REPORT_FILE = REPORT_DIR / "security_analysis_report.txt"

UPLOAD_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

ALLOWED_EXTENSIONS = {".log", ".txt"}


def render_dashboard(log_path, threshold, source_name, error=None):
    results = analyze_logs(log_path, threshold)
    report = create_report(results, threshold)

    REPORT_FILE.write_text(report + "\n", encoding="utf-8")

    suspicious_rows = [
        (
            ip,
            count,
            ", ".join(sorted(results["failed_users"][ip]))
        )
        for ip, count in results["suspicious_ips"].items()
    ]

    return render_template(
        "index.html",
        results=results,
        threshold=threshold,
        source_name=source_name,
        failed_rows=results["failed_attempts"].most_common(),
        success_rows=results["successful_logins"].most_common(),
        suspicious_rows=suspicious_rows,
        total_failed=sum(results["failed_attempts"].values()),
        total_success=sum(results["successful_logins"].values()),
        error=error
    )


@app.route("/", methods=["GET"])
def dashboard():
    if not SAMPLE_LOG.is_file():
        return "Sample log file not found. Check data/sample_auth.log", 404

    return render_dashboard(
        SAMPLE_LOG, 5, "Sample authentication log"
    )


@app.route("/analyze", methods=["POST"])
def analyze_upload():
    uploaded = request.files.get("logfile")

    try:
        threshold = int(request.form.get("threshold", "5"))
    except ValueError:
        return render_dashboard(
            SAMPLE_LOG, 5, "Sample authentication log",
            "Threshold must be a whole number."
        )

    if not 1 <= threshold <= 1000:
        return render_dashboard(
            SAMPLE_LOG, 5, "Sample authentication log",
            "Threshold must be between 1 and 1000."
        )

    if not uploaded or not uploaded.filename:
        return render_dashboard(
            SAMPLE_LOG, threshold, "Sample authentication log",
            "Please select a log file to upload."
        )

    extension = Path(uploaded.filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        return render_dashboard(
            SAMPLE_LOG, threshold, "Sample authentication log",
            "Only .log and .txt files are accepted."
        )

    temporary_path = None

    try:
        with NamedTemporaryFile(
            mode="wb",
            suffix=extension,
            prefix="security-log-",
            dir=UPLOAD_DIR,
            delete=False
        ) as temporary_file:
            uploaded.save(temporary_file)
            temporary_path = Path(temporary_file.name)

        return render_dashboard(
            temporary_path,
            threshold,
            Path(uploaded.filename).name
        )

    except OSError:
        return render_dashboard(
            SAMPLE_LOG, threshold, "Sample authentication log",
            "The uploaded file could not be processed."
        )

    finally:
        if temporary_path and temporary_path.exists():
            temporary_path.unlink()


@app.route("/download-report")
def download_report():
    if not REPORT_FILE.is_file():
        return "No report is available yet.", 404

    return send_file(
        REPORT_FILE,
        as_attachment=True,
        download_name="security_analysis_report.txt",
        mimetype="text/plain"
    )


@app.errorhandler(413)
def file_too_large(error):
    return "File too large. Maximum upload size is 2 MB.", 413


if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 5000))
    print("Starting Intelligent Security Log Analyzer...")
    app.run(host="0.0.0.0", port=port, debug=False)
