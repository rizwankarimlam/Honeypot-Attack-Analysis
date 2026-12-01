FROM python:3.12-slim
RUN pip install --no-cache-dir paramiko
COPY attack_sim.py /attack_sim.py
CMD ["python", "-u", "/attack_sim.py"]
