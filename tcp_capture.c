#include <stdlib.h>
#include <stdio.h>
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h"   // ethheader, ipheader, tcpheader, TH_OFF 매크로 포함

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
    struct ethheader *eth = (struct ethheader *)packet;
    if (ntohs(eth->ether_type) != 0x0800) return; // IP가 아니면 무시

    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));
    if (ip->iph_protocol != IPPROTO_TCP) return;   // TCP가 아니면 무시

    int ip_header_len = ip->iph_ihl * 4;
    struct tcpheader *tcp = (struct tcpheader *)((u_char *)ip + ip_header_len);
    int tcp_header_len = TH_OFF(tcp) * 4;

    // Ethernet src/dst MAC 출력
    printf("src MAC: ");
    for(int i=0; i<6; i++){
        printf("%02x", eth->ether_shost[i]);
    }
    printf("\n");
    printf("dst MAC: ");
    for(int i=0; i<6; i++){
        printf("%02x", eth->ether_dhost[i]);
    }
    printf("\n");
    // IP src/dst 출력
    printf("src IP: %s\ndst IP: %s\n", inet_ntoa(ip->iph_sourceip), inet_ntoa(ip->iph_destip));
    // TCP src/dst port 출력
    printf("TCP src port: %x\ndst port: %x\n", ntohs(tcp->tcp_sport), ntohs(tcp->tcp_dport));

    u_char *payload = (u_char *)tcp + tcp_header_len;
    int total_len = ntohs(ip->iph_len);
    int payload_len = total_len - ip_header_len - tcp_header_len;

    // payload_len > 0 이면 payload를 HTTP 메시지로 출력
    if(payload_len > 0){
        fwrite(payload, 1, payload_len, stdout);
        printf("\n");
    }else{
        printf("no HTTP message.\n");
    }
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *alldevs; // 네트워크 인터페이스 조회용
    struct bpf_program fp;
    char filter_exp[] = "tcp";   // TCP만 캡처
    bpf_u_int32 net;

    if(pcap_findalldevs(&alldevs, errbuf) == -1){ 
        fprintf(stderr, "인터페이스 조회 실패: %s\n", errbuf);
        exit(1);
    }else if(alldevs == NULL){
        fprintf(stderr, "사용 가능한 인터페이스가 없습니다.\n");
        exit(1);
    }else{
        fprintf(stderr, "사용할 인터페이스: %s\n", alldevs->name);
        handle = pcap_open_live(alldevs->name, BUFSIZ, 1, 1000, errbuf); // 기기의 사용 가능한 네트워크 인터페이스 사용
    }
    if (handle == NULL) { fprintf(stderr, "%s\n", errbuf); exit(1); }

    pcap_compile(handle, &fp, filter_exp, 0, net);
    if (pcap_setfilter(handle, &fp) != 0) {
        pcap_perror(handle, "Error:");
        exit(EXIT_FAILURE);
    }

    pcap_loop(handle, -1, got_packet, NULL);
    pcap_freealldevs(alldevs); // 네트워크 인터페이스 해제
    pcap_close(handle);
    return 0;
}