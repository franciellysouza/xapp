# Bibliotecas OSC
from ricxappframe.xapp_frame import Xapp
import ricxappframe.rmr.rmr as rmr
from mdclogpy import Logger, Level
from ricxappframe import xapp_rest, xapp_subscribe

# Outras bibliotecas
from time import sleep
from threading import Thread
import signal
import json
import requests
from typing import Dict
import random
import statistics
import asn1tools
import typing
import os
import base64
from pycrate_asn1rt.err import ASN1ObjErr
from e2ap import E2AP_PDU_Descriptions
from generated import E2SM_RC_IEs


STANDARD_DEVIATION = 1.5

class XappStochastic:
    # Classe Xapp é utilizada pois a lógica de negócio da xApp não se limita apenas a responder mensagens recebidas
    def __init__(self):
        # Inicializando logger para a xApp
        self.logger = Logger(name="XappStochastic")
        self.logger.set_level(Level.DEBUG)

        self.logger.info("Inicializando a xApp.")

        # Instancia a xApp com os parâmetros obrigatórios
        self._xapp = Xapp(entrypoint=self._entrypoint, rmr_port=4560, use_fake_sdl=False)
        self._shutdown = False 
        self._thread = True 
        self._ready = False
        self.subscription_responses:Dict[int, Dict] = {} # Stores the subscription responses for each E2 node inventory name
        self.sub_id_to_node:Dict[str, str] = {} # Maps subscription IDs to E2 node inventory names
        self._previous_cycle_prbs = [20]

        # Captura sinais para encerramento seguro
        '''
        SIGTERM → Sinal enviado quando o sistema quer encerrar um processo de forma controlada.
        SIGQUIT → Similar ao SIGINT, mas pode gerar um dump de memória.
        SIGINT → Enviado quando o usuário pressiona Ctrl+C.
        '''
        signal.signal(signal.SIGTERM, self._handle_signal)
        signal.signal(signal.SIGQUIT, self._handle_signal)
        signal.signal(signal.SIGINT, self._handle_signal)
        
         # Starting a threaded HTTP server listening to any host at port 8080 
        self.http_server = xapp_rest.ThreadedHTTPServer("0.0.0.0", 8080)
        self.http_server.handler.add_handler(self.http_server.handler, method="GET", name="config", uri="/ric/v1/config", callback=self.config_handler)
        self.http_server.handler.add_handler(self.http_server.handler, method="GET", name="liveness", uri="/ric/v1/health/alive", callback=self.liveness_handler)
        self.http_server.handler.add_handler(self.http_server.handler, method="GET", name="readiness", uri="/ric/v1/health/ready", callback=self.readiness_handler)
        self.http_server.handler.add_handler(self.http_server.handler, method="POST", name="sub_resp", uri="/ric/v1/subscriptions/response", callback=self.subscription_response_handler)
        self.http_server.handler.add_handler(self.http_server.handler, method="GET", name="resubscribe", uri="/ric/v1/resubscribe", callback=self.resubscribe_handler)
        self.logger.info("Starting HTTP server.")
        self.http_server.start() 

        # xApp is ready to start
        self._ready = True
        self.logger.info("xApp is ready.")


    def _handle_signal(self, signum: int, frame):
        """
        Chamada quando e recebido um sinal para parar a execução.
        """
        self.logger.info("Sinal recebido {} para parar a xApp.".format(signal.Signals(signum).name))
        self.stop() 

    def stop(self):
        """
        Terminates the xApp. Can only be called if the xApp is running in threaded mode.
        """
        self._shutdown = True
        self.unsubscribe_from_e2_nodes()
        self.logger.info("Calling framework termination to unregister the xApp from AppMgr.")
        self._xapp.stop()
        self.http_server.stop()
        
    
    def _entrypoint(self, _):
        """Loop principal da xApp."""
        if self._thread:
            self.logger.info("Começando loop no modo thread")
            Thread(target=self._loop).start()
        else:
            self.logger.info("Começando loop sem modo thread")
            self._loop()
    
    def extract_primary_nr_cgi(self, data):

        if isinstance(data, dict):

            # O CGI principal costuma aparecer diretamente na estrutura do UE
            if data.get("ranParameter-ID") == 10001:
                value_type = data.get("ranParameter-valueType")
                if value_type and isinstance(value_type, tuple):
                    value_struct = value_type[1]
                    if "ranParameter-value" in value_struct:
                        v = value_struct["ranParameter-value"]
                        if v[0] == "valueOctS":
                            print(v[1])
                            return v[1]   # retorna os bytes do CGI principal

            # percorrer recursivamente
            for v in data.values():
                cgi = self.extract_primary_nr_cgi(v)
                if cgi:
                    return cgi

        elif isinstance(data, list):
            for item in data:
                cgi = self.extract_primary_nr_cgi(item)
                if cgi:
                    return cgi

        elif isinstance(data, tuple):
            for item in data:
                cgi = self.extract_primary_nr_cgi(item)
                if cgi:
                    return cgi

        return None
    
    def decode_nr_cgi_python(self, nrcgi):
        # Extrai PLMN
        plmn = nrcgi['pLMNIdentity']
        mcc = plmn[0]
        mnc = plmn[1]
        
        #print(nrcgi['nRCellIdentity'])

        # Extrai NRCellIdentity (tuple)
        nrci_bytes, bits_unused = nrcgi['nRCellIdentity']
        #print(bits_unused)

        #nrci_bytes = nrci_bytes.rjust(5, b'\x00')


        nci = (
            (nrci_bytes[0] << 32) |
            (nrci_bytes[1] << 24) |
            (nrci_bytes[2] << 16) |
            (nrci_bytes[3] << 8)  |
            nrci_bytes[4]
        )

        nci >>= bits_unused

        PCI_BITS = 36-29
        pci = nci & ((1 << PCI_BITS) - 1)
        gnb_id = nci >> PCI_BITS

        return mcc, mnc, nci, gnb_id, pci
    
    def _loop(self):
        """
        Loop principal da xApp: recebe mensagens RMR, decodifica ASN.1 e extrai métricas.
        """
        base_dir = os.path.dirname(__file__)

        # Compilar schemas ASN.1
        schema_files = [
            os.path.join(base_dir, "E2SM-RC-R003-v03.00.asn1"),
            os.path.join(base_dir, "E2SM-R003-v03.00.asn1")
        ]

        asn = asn1tools.compile_files(schema_files, codec="per")
        #raw_data = summary[rmr.RMR_MS_PAYLOAD]
        e2ap_pdu = E2AP_PDU_Descriptions.E2AP_PDU
        message = E2SM_RC_IEs.E2SM_RC_IndicationMessage

        while not self._shutdown:
            # Pega todas as mensagens RMR recebidas
            for summary, sbuf in self._xapp.rmr_get_messages():
                """payload_bytes = summary.get("payload")
                
                #dec = asn.decode('E2AP-PDU', payload_bytes)
                
                e2ap_pdu.from_aper(payload_bytes)

                # extrai o valor decodificado (dict)
                pdu = e2ap_pdu.get_val()
                ric_indication_message = None
                protocol_ies = pdu[1]['value'][1]['protocolIEs']

                ric_indication_message = next(
                    (ie['value'][1] for ie in protocol_ies if ie['value'][0] == 'RICindicationMessage'),
                    None
                )
                
                decoded_ric = asn.decode('E2SM-RC-IndicationMessage', ric_indication_message)
                self.logger.info(f"Mensagem: {repr(decoded_ric)}")
                
                nr_cgi = self.extract_primary_nr_cgi(decoded_ric)
                print(nr_cgi)"""

                #sleep(2)
                try:
                    e2ap_pdu.from_aper(summary.get("payload"))    # raises ASN1ObjErr
                    pdu = e2ap_pdu.get_val()
                    #self.logger.debug(f"E2AP Indication PDU is {pdu}")

                    if pdu[0] == 'initiatingMessage':
                        #ies = e2ap_pdu.get_val_at(['initiatingMessage', 'value', 'RICindication', 'protocolIEs'])   # raises ASN1Err
                        #ric_indication_message = next(
                        #    (ie['value'][1] for ie in ies if ie['value'][0] == 'RICindicationMessage'),
                        #    None
                        #)
                        #self.logger.info("Mensagem_bytes: %r", ric_indication_message)
                        #decoded_ric = asn.decode('E2SM-RC-IndicationMessage', ric_indication_message)
                        #self.logger.info(f"Decoded: {repr(decoded_ric)}")
                        """ies = e2ap_pdu.get_val_at(['initiatingMessage', 'value', 'RICindication', 'protocolIEs'])   # raises ASN1Err
                        for ie in ies:

                            if ie['value'][0] == 'RICindicationMessage':
                                try:
                                    message.from_aper(ie['value'][1])  # raises ASN1ObjErr
                                    decoded_ric = message.get_val_at(['indicationMessage-formats', 'indicationMessage-Format1'])   # raises ASN1Err
                                    self.logger.info(f"RC Indication Message is {decoded_ric}")

                                except ASN1ObjErr as ex:
                                    self.logger.error(f"Unable to decode E2AP Indication Message. Reason: {type(ex).__name__} - {ex}")
                        
                                primary_cgi = self.extract_primary_nr_cgi(decoded_ric)
                                self.logger.info(f"Mensagem: {repr(primary_cgi)}")

                                if primary_cgi:
                                    nrcgi = asn.decode('NR-CGI', primary_cgi)
                                    
                                    x = self.decode_nr_cgi_python(nrcgi)
                                    self.logger.info(f"Mensagem: {repr(x)}")"""
                                    
                        if pdu[0] == 'initiatingMessage':
                            ies = e2ap_pdu.get_val_at(['initiatingMessage', 'value', 'RICindication', 'protocolIEs'])   # raises ASN1Err
                            for ie in ies:
                                    
                                if ie['value'][0] == 'RICindicationMessage':
                                    try:
                                        # 1. Decodificar os bytes
                                        message.from_aper(ie['value'][1])
                                        choice_data = message.get_val_at(['ric-indicationMessage-formats'])
                                        
                                        format_name = choice_data[0]  # Ex: 'indicationMessage-Format1'
                                        format_value = choice_data[1] # O dicionário com os dados
                                        
                                        self.logger.info(f"Formato recebido: {format_name}")

                                        decoded_ric = format_value
                                        primary_cgi = self.extract_primary_nr_cgi(decoded_ric)
                                        self.logger.info(f"CGI Extraído: {repr(primary_cgi)}")

                                    except ASN1ObjErr as ex:
                                        self.logger.error(f"Erro de decodificação ASN1: {ex}")
                                    except KeyError as ex:
                                        self.logger.error(f"Erro de chave (campo faltando): {ex}")
                                    except Exception as ex:
                                        self.logger.error(f"Erro inesperado: {type(ex).__name__} - {ex}")
                        
                    else:
                        self.logger.error(f"Expecting PDU initiatingMessage, but got {pdu[0]}")

                except ASN1ObjErr as ex:
                        self.logger.error(f"Unable to decode E2AP Indication. Reason: {type(ex).__name__} - {ex}")
                        
    def process_indication_message(self, message_bytes):
        self.logger.debug("Processing RIC Indication Message")
        message = E2SM_RC_IEs.E2SM_RC_IndicationMessage

        try:
            message.from_aper(message_bytes)  # raises ASN1ObjErr
            data = message.get_val_at(['indicationMessage-formats', 'indicationMessage-Format1'])   # raises ASN1Err
            self.logger.info(f"KPM Indication Message is {data}")

        except ASN1ObjErr as ex:
            self.logger.error(f"Unable to decode E2AP Indication Message. Reason: {type(ex).__name__} - {ex}")
            
    def start(self):
        """Inicia a xApp."""
        self.subscribe_to_e2_nodes()
        self._xapp.run() 
        
    def subscription_response_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP POST /ric/v1/subscriptions/response request.
        """
        sub_resp = json.loads(data.decode())
        self.logger.info(f"SubResp: {sub_resp}")
        self.logger.info("Received POST /ric/v1/subscriptions/response request with data {}.".format(sub_resp))
        nodeb = self.sub_id_to_node[sub_resp["SubscriptionId"]]
        self.subscription_responses[nodeb]["SubscriptionInstances"] = sub_resp["SubscriptionInstances"]
        response = xapp_rest.initResponse(
            status=200, # Status = 200 OK
            response="ACK subscription response"
        ) # Initiating HTTP response
        return response
        
    def resubscribe_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP GET /ric/v1/resubscribe request.
        """
        self.logger.info("Received GET /ric/v1/resubscribe request, resubscribing to E2 Nodes")
        self.unsubscribe_from_e2_nodes()
        self.subscribe_to_e2_nodes()
        response = xapp_rest.initResponse(
            status=200, # Status = 200 OK
            response="ACK subscription response"
        ) # Initiating HTTP response
        return response
        
    def subscribe_to_e2_nodes(self):
        """
        Subscribes to all available E2 nodes.
        """
        e2_nodes = self._xapp.GetListNodebIds()
        
        sub_trs_id = self._xapp.sdl_get(namespace="xappstochastic", key="subscription_transaction_id")
        if sub_trs_id is None:
            sub_trs_id = 54321
        for node in e2_nodes:
            self.logger.info(f"Subscribing to node {node.inventory_name}") # We use the inventory name as the node ID 

            # Sending the subscription request
            resp = requests.post(
                "http://service-ricplt-submgr-http.ricplt.svc.cluster.local:8088/ric/v1/subscriptions",
                json=self.generate_subscription_request(node.inventory_name, sub_trs_id)
            )
            #data = resp.json() # {"SubscriptionId": "my_string_id", "SubscriptionInstances": null}
            self.logger.info(f"Response: {resp}")
            if resp.status_code == 204 or not resp.text.strip():
                self.logger.error("Empty response received from submgr")
                return

            try:
                data = resp.json()
                self.logger.info(f"Data: {data}")
            except requests.exceptions.JSONDecodeError:
                self.logger.error(f"Invalid JSON response: {resp.text}")
                return

            status = resp.status_code
            reason = resp.reason

            self.sub_id_to_node[data["SubscriptionId"]] = node.inventory_name
            self.subscription_responses[node.inventory_name] = data
            self.logger.debug(f"Subscription response from {node.inventory_name}: status = {status}, reason = {reason}, data = {data}")
            self._xapp.sdl_set(namespace="xappstochastic", key="subscription_transaction_id", value=sub_trs_id+1) # Update sub_trs_id on SDL
        
    def unsubscribe_from_e2_nodes(self):
        """
        Unsubscribes from all subscribed E2 nodes (stored in the self.subscription_responses dict).
        """
                
        for sub_id in self.sub_id_to_node.keys():
            resp = requests.delete(
                f"http://service-ricplt-submgr-http.ricplt.svc.cluster.local:8088/ric/v1/subscriptions/{sub_id}"
            )
            status = resp.status_code
            reason = resp.reason
            self.logger.info(f"Unsubscribe from sub id {sub_id}: status = {status}, reason = {reason}")
    
    def config_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP GET /ric/v1/config request.
        """
        #self.logger.info("Received GET /ric/v1/config request with content type {}.".format(ctype))
        response = xapp_rest.initResponse(
            status=200, # Status = 200 OK
            response="Config data"
        ) # Initiating HTTP response
        response['payload'] = json.dumps(self._xapp._config_data) # Payload = the xApp config-file
        #self.logger.debug("Config handler response: {}.".format(response))
        return response
    
    def liveness_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP GET /ric/v1/health/alive request.
        """
        #self.logger.info("Received GET /ric/v1/health/alive request with content type {}.".format(ctype))
        response = xapp_rest.initResponse(
            status=200, # Status = 200 OK
            response="Liveness"
        ) # Initiating HTTP response
        response['payload'] = json.dumps({"status": "Healthy"}) # Payload = status: Healthy
        #self.logger.debug("Liveness handler response: {}.".format(response))
        return response

    def readiness_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP GET /ric/v1/health/ready request.
        """
        #self.logger.info("Received GET /ric/v1/health/ready request with content type {}.".format(ctype))
        if self._ready:
            response = xapp_rest.initResponse(
                status=200, # Status = 200 OK
                response="Readiness"
            ) # Initiating HTTP response
            response['payload'] = json.dumps({"status": "Ready"}) # Payload = status: Healthy
        else:
            response = xapp_rest.initResponse(
                status=503, # Status = 503 Service Unavailable
                response="Readiness"
            )
            response['payload'] = json.dumps({"status": "Not ready"})
        #self.logger.debug("Readiness handler response: {}.".format(response))
        return response
    # ------------------ SUBSCRIPTION REQUEST JSON

    
    def generate_subscription_request(self, inventory_name, subscription_transaction_id):  
        eventtrigger = {
            "uEInfoChange-List": [
                {
                    "ric-eventTriggerCondition-ID": 1,
                    "triggerType": (
                        "triggerType-Choice-RRCstate", 
                        {
                            "rrcState-List": [
                                {
                                    "stateChangedTo": "rrc-connected"
                                }
                            ]
                        }
                    )
                }
            ]
        } 
        
        action_definition = {
        "ric-Style-Type": 4,
        "ric-actionDefinition-formats": (
            "actionDefinition-Format1",
            {
                "ranP-ToBeReported-List": [
                    {
                        'ranParameter-ID': 202,
                        'ranParameter-valueType': (
                            'ranP-Choice-ElementTrue',
                            {
                                'ranParameter-value': 'RRC State Changed To'
                            }
                        )
                    },
                    {
                        "ranParameter-ID": 21503,
                        "ranParameter-Definition": {
                            "ranParameter-Definition-Choice": (
                                "choiceSTRUCTURE",
                                {
                                    "ranParameter-STRUCTURE": [
                                        {
                                            "ranParameter-ID": 21504,
                                            "ranParameter-name": "Primary Cell of MCG - NR Cell",
                                            "ranParameter-Definition": {
                                                "ranParameter-Definition-Choice": (
                                                    "choiceLIST",
                                                    {
                                                        "ranParameter-List": [
                                                            {
                                                                "ranParameter-ID": 10001,
                                                                "ranParameter-name": "NR CGI"
                                                            },
                                                            {
                                                                "ranParameter-ID": 10101,
                                                                "ranParameter-name": "Reported NR RRC Measurements",
                                                                "ranParameter-Definition": {
                                                                    "ranParameter-Definition-Choice": (
                                                                        "choiceSTRUCTURE",
                                                                        {
                                                                            "ranParameter-STRUCTURE": [
                                                                                {
                                                                                    "ranParameter-ID": 10102,
                                                                                    "ranParameter-name": "Cell Results",
                                                                                    "ranParameter-Definition": {
                                                                                        "ranParameter-Definition-Choice": (
                                                                                            "choiceSTRUCTURE",
                                                                                            {
                                                                                                "ranParameter-STRUCTURE": [
                                                                                                    {
                                                                                                        "ranParameter-ID": 10106,
                                                                                                        "ranParameter-name": "CSI-RS Results",
                                                                                                        "ranParameter-Definition": {
                                                                                                            "ranParameter-Definition-Choice": (
                                                                                                                "choiceLIST",
                                                                                                                {
                                                                                                                    "ranParameter-List": [
                                                                                                                        {
                                                                                                                            "ranParameter-ID": 12501,
                                                                                                                            "ranParameter-name": "RSRP"
                                                                                                                        },
                                                                                                                        {
                                                                                                                            "ranParameter-ID": 12502,
                                                                                                                            "ranParameter-name": "RSRQ"
                                                                                                                        },
                                                                                                                        {
                                                                                                                            "ranParameter-ID": 12503,
                                                                                                                            "ranParameter-name": "SINR"
                                                                                                                        }
                                                                                                                    ]
                                                                                                                }
                                                                                                            )
                                                                                                        }
                                                                                                    }
                                                                                                ]
                                                                                            }
                                                                                        )
                                                                                    }
                                                                                }
                                                                            ]
                                                                        }
                                                                    )
                                                                }
                                                            }
                                                        ]
                                                    }
                                                )
                                            }
                                        }
                                    ]
                                }
                            )
                        }
                    },
                   {
                    "ranParameter-ID": 21528,
                    "ranParameter-Definition": {
                        "ranParameter-Definition-Choice": (
                            "choiceLIST",
                            {
                                "ranParameter-List": [
                                    {
                                        "ranParameter-ID": 21529,
                                        "ranParameter-name": "Neighbor Cell Item",
                                        "ranParameter-Definition": {
                                            "ranParameter-Definition-Choice": (
                                                "choiceSTRUCTURE",
                                                {
                                                    "ranParameter-STRUCTURE": [
                                                        {
                                                            "ranParameter-ID": 21530,
                                                            "ranParameter-name": "CHOICE Neighbor Cell",
                                                            "ranParameter-Definition": {
                                                                "ranParameter-Definition-Choice": (
                                                                    "choiceSTRUCTURE",
                                                                    {
                                                                        "ranParameter-STRUCTURE": [
                                                                            {
                                                                                "ranParameter-ID": 21531,
                                                                                "ranParameter-name": "NR Cell",
                                                                                "ranParameter-Definition": {
                                                                                    "ranParameter-Definition-Choice": (
                                                                                        "choiceSTRUCTURE",
                                                                                        {
                                                                                            "ranParameter-STRUCTURE": [
                                                                                                {
                                                                                                    "ranParameter-ID": 10001,
                                                                                                    "ranParameter-name": "NR CGI"
                                                                                                },
                                                                                                {
                                                                                                    "ranParameter-ID": 10101,
                                                                                                    "ranParameter-name": "Reported NR RRC Measurements",
                                                                                                    "ranParameter-Definition": {
                                                                                                        "ranParameter-Definition-Choice": (
                                                                                                            "choiceSTRUCTURE",
                                                                                                            {
                                                                                                                "ranParameter-STRUCTURE": [
                                                                                                                    {
                                                                                                                        "ranParameter-ID": 10102,
                                                                                                                        "ranParameter-name": "Cell Results",
                                                                                                                        "ranParameter-Definition": {
                                                                                                                            "ranParameter-Definition-Choice": (
                                                                                                                                "choiceSTRUCTURE",
                                                                                                                                {
                                                                                                                                    "ranParameter-STRUCTURE": [
                                                                                                                                        {
                                                                                                                                            "ranParameter-ID": 10106,
                                                                                                                                            "ranParameter-name": "CSI-RS Results",
                                                                                                                                            "ranParameter-Definition": {
                                                                                                                                                "ranParameter-Definition-Choice": (
                                                                                                                                                    "choiceLIST",
                                                                                                                                                    {
                                                                                                                                                        "ranParameter-List": [
                                                                                                                                                            {
                                                                                                                                                                "ranParameter-ID": 12501,
                                                                                                                                                                "ranParameter-name": "RSRP"
                                                                                                                                                            },
                                                                                                                                                            {
                                                                                                                                                                "ranParameter-ID": 12502,
                                                                                                                                                                "ranParameter-name": "RSRQ"
                                                                                                                                                            },
                                                                                                                                                            {
                                                                                                                                                                "ranParameter-ID": 12503,
                                                                                                                                                                "ranParameter-name": "SINR"
                                                                                                                                                            }
                                                                                                                                                        ]
                                                                                                                                                    }
                                                                                                                                                )
                                                                                                                                            }
                                                                                                                                        }
                                                                                                                                    ]
                                                                                                                                }
                                                                                                                            )
                                                                                                                        }
                                                                                                                    }
                                                                                                                ]
                                                                                                            }
                                                                                                        )
                                                                                                    }
                                                                                                }
                                                                                            ]
                                                                                        }
                                                                                    )
                                                                                }
                                                                            }
                                                                        ]
                                                                    }
                                                                )
                                                            }
                                                        }
                                                    ]
                                                }
                                            )
                                        }
                                    }
                                ]
                            }
                        )
                    }
                }
                ]
            }
        )
    }
        base_dir = os.path.dirname(__file__)

        schema_files = [
            os.path.join(base_dir, "E2SM-RC-R003-v03.00.asn1"),
            os.path.join(base_dir, "E2SM-R003-v03.00.asn1")
        ]
        e2sm_rc = asn1tools.compile_files(schema_files, codec="per")

        encoded_et = e2sm_rc.encode("E2SM-RC-EventTrigger-Format4", eventtrigger)
        enc_bytes_et = list(encoded_et)
        
        encoded_ad = e2sm_rc.encode("E2SM-RC-ActionDefinition", action_definition)
        enc_bytes_ad = list(encoded_ad)

        return {
            "SubscriptionId":"",
            "ClientEndpoint": {
                "Host":"service-ricxapp-xappstochastic-http.ricxapp",
                "HTTPPort":8080,
                "RMRPort":4560
            },
            "Meid":inventory_name, 
            "RANFunctionID":1,
            "E2SubscriptionDirectives":{ # Optional
                "E2TimeoutTimerValue":2, # Default = 2
                "E2RetryCount":2, # Default = 2
                "RMRRoutingNeeded":True # Default = True
            },
            "SubscriptionDetails":[ # Can make multiple subscriptions
                {
                    "XappEventInstanceId":subscription_transaction_id, # "Transaction id"
                    "EventTriggers": enc_bytes_et,
                    "ActionToBeSetupList":[
                        {
                            "ActionID": 0,
                            "ActionType": "report", # Default = "report"
                            "ActionDefinition": enc_bytes_ad, # Default = [0]
                            "SubsequentAction":{
                                "SubsequentActionType":"continue",
                                "TimeToWait":"w10ms" # Default = "zero"
                            }
                        }
                    ]
                }
            ]
        }
        

