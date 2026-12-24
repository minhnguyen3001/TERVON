# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import psycopg2


def connect():
    return psycopg2.connect(host="10.20.0.15", dbname="orders")
