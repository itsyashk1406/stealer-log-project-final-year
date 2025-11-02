FROM python:3.11

WORKDIR /app

# Install dependencies
RUN pip install --no-cache-dir streamlit psycopg2-binary pandas

# Copy dashboard code
COPY . /app

# Command to run Streamlit
CMD ["streamlit", "run", "dashboard.py", "--server.port=8501", "--server.address=0.0.0.0"]
