FROM ubuntu:18.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    build-essential \
    g++-aarch64-linux-gnu \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY . /app

CMD ["sh", "-c", "mkdir -p out && aarch64-linux-gnu-g++ -s -O3 -std=c++11 -o out/vr2bridge vr2bridge.cpp"]