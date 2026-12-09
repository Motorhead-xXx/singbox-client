FROM alpine:3.24
RUN apk add --no-cache openvpn nftables
COPY up.sh /etc/openvpn/up.sh
COPY down.sh /etc/openvpn/down.sh
RUN chmod +x /etc/openvpn/up.sh /etc/openvpn/down.sh
ENTRYPOINT ["openvpn", "--config", "/etc/openvpn/client.ovpn"]
