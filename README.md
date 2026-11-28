![Sentinel banner showing an empty network operations workstation and highlighted packet activity](assets/readme-banner.jpg)

# Sentinel

Sentinel is a defensive packet-capture dashboard for saved Wireshark captures. Upload an Ethernet PCAP or PCAPNG to see protocol counts, communicating IP addresses, and evidence of TCP connection bursts.

## Run the demo

```sh
python -m pip install -r requirements.txt
python -m flask --app app run
```

Open http://127.0.0.1:5000. **Try ordinary traffic** shows three fictional packets with no finding. **Try port burst** shows 40 fictional TCP packets and the first window that meets the detection rule. The sample script writes packet headers to disk without transmitting traffic.

## Detection rule

For each source and destination IP pair, Sentinel examines initial TCP SYN packets without ACK. It flags the first window with at least 20 distinct destination ports within 10 seconds. Repeated attempts to the same port count once toward the threshold. The finding displays the time bounds, packet count, and ports. The rule is a review cue. Legitimate inventory or testing traffic can trigger it.

The dashboard shows the 15 most active directed address pairs and caps analysis at 50,000 packets and an 8 MB upload request. It reads packet headers locally and does not save uploaded captures.

## Optional AWS summary

Set `BEDROCK_MODEL_ID` to a text model or inference profile supporting Amazon Bedrock Converse. Configure AWS credentials through the SDK credential chain and specify the AWS region. The AWS identity needs `bedrock:InvokeModel` for the selected model or profile. Select the summary checkbox to request AI narration. Only aggregate counts go to Bedrock. The findings are calculated in Python and work without AWS. Bedrock inference can incur charges.

Use the development server locally with captures you have permission to inspect.
