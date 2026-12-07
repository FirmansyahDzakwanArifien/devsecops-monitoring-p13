FROM alpine:latest
RUN apk add --no-cache bash curl sshpass openssh-client
COPY simulate.sh /simulate.sh
RUN chmod +x /simulate.sh
ENTRYPOINT ["/simulate.sh"]
CMD ["all"]
