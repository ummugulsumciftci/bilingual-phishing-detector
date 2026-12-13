@echo off
rem Reproduces every result of the chapter. Run from anywhere; needs .env with GEMINI_API_KEY
rem and the datasets in data\raw (see data\README.md).
cd /d "%~dp0.."

python -m pytest -q || exit /b 1
python src\build_dataset.py --n 100 || exit /b 1
python src\evaluate.py --end 50 || exit /b 1
python src\evaluate.py --start 51 || exit /b 1
python src\evaluate.py --llm --start 51 || exit /b 1
python src\attack_generator.py || exit /b 1
python src\attack_eval.py --llm --tag v2 || exit /b 1
python src\stats_report.py || exit /b 1
python src\make_figures.py || exit /b 1
echo Done. Results are in benchmarks\results\
