# ==================================================================================
#   Copyright (c) 2020 Samsung Electronics Co., Ltd. All Rights Reserved.
# ==================================================================================
FROM alpine:3.11 as bldr

ARG rmr_version=4.8.0

RUN apk update && apk add autoconf automake build-base cmake libtool pkgconfig git sudo
RUN git clone --branch $rmr_version https://gerrit.oran-osc.org/r/ric-plt/lib/rmr \
    && cd rmr \
    && mkdir .build; cd .build \
    && echo "<<<installing rmr devel headers>>>" \
    && cmake .. -DDEV_PKG=1; make install \
    && echo "<<< installing rmr .so>>>" \
    && cmake .. -DDEV_PKG=0; make install

FROM python:3.8-alpine

ARG frame_version=3.2.0

# Copia RMR do builder
COPY --from=bldr /usr/local/bin/rmr* /usr/local/bin/
COPY --from=bldr /usr/local/include/rmr /usr/local/include/rmr
COPY --from=bldr /usr/local/lib64/librmr* /usr/local/lib64/

ENV LD_LIBRARY_PATH=/usr/local/lib/:/usr/local/lib64

# Dependências do Python e build tools
RUN apk update && apk add gcc musl-dev bash git

# RMR setup
RUN mkdir -p /opt/route/
COPY init/routes.rt /opt/route/routes.rt
ENV RMR_SEED_RT=/opt/route/routes.rt
ENV RMR_LOG_VLEVEL=4

# Clona xApp frame
RUN git clone -b ${frame_version} https://github.com/o-ran-sc/ric-plt-xapp-frame-py /ric-plt-xapp-frame-py/

# Instala pacotes Python necessários
RUN pip install --upgrade pip && \
    pip install certifi six python_dateutil setuptools urllib3 logger requests inotify_simple mdclogpy google-api-python-client msgpack ricsdl asn1tools pycrate

# Ajustes para pacotes Python do xApp frame
RUN touch /ric-plt-xapp-frame-py/ricxappframe/entities/__init__.py && \
    touch /ric-plt-xapp-frame-py/ricxappframe/entities/rnib/__init__.py
RUN pip install /ric-plt-xapp-frame-py/

# Copia o xApp custom
COPY setup.py /tmp
COPY src/ /tmp/src
COPY init/ /tmp/init
RUN pip install /tmp

# Copia o arquivo ASN para o local esperado
COPY src/E2SM-RC-R003-v03.00.asn1 /usr/local/lib/python3.8/site-packages/src/E2SM-RC-R003-v03.00.asn1
COPY src/E2SM-R003-v03.00.asn1 /usr/local/lib/python3.8/site-packages/src/E2SM-R003-v03.00.asn1
COPY src/E2AP-R003-v03.00.asn1 /usr/local/lib/python3.8/site-packages/src/E2AP-R003-v03.00.asn1
COPY src/e2ap.py /usr/local/lib/python3.8/site-packages/
COPY src/e2ap.json /usr/local/lib/python3.8/site-packages/
COPY src/generated.py /usr/local/lib/python3.8/site-packages/


ENV PYTHONUNBUFFERED=1

# Set up ConfigMap
RUN mkdir -p /opt/ric/config && chmod -R 755 /opt/ric/config
COPY init/ /opt/ric/config
ENV CONFIG_FILE=/opt/ric/config/config-file.json

# Comando de execução do xApp
CMD run-xapp-entrypoint.py
