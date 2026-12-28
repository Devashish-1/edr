import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";

const sessionDuration = 15 * 60_000;
const iceServers = [{ urls: "stun:stun.l.google.com:19302" }];

function description(value: string, type: RTCSdpType): RTCSessionDescriptionInit {
  if (value.length > 32_000 || !value.startsWith("v=0")) {
    throw new Error("Invalid session code.");
  }
  return { type, sdp: value };
}

async function gather(peer: RTCPeerConnection) {
  await new Promise<void>((resolve, reject) => {
    function finish() {
      clearTimeout(timeout);
      peer.removeEventListener("icegatheringstatechange", check);
    }
    function check() {
      if (peer.iceGatheringState !== "complete") return;
      finish();
      resolve();
    }
    const timeout = window.setTimeout(() => {
      finish();
      reject(new Error("Network setup timed out. Start a new session."));
    }, 12_000);
    peer.addEventListener("icegatheringstatechange", check);
    check();
  });
  if (!peer.localDescription) throw new Error("Session code unavailable.");
  return peer.localDescription.sdp;
}

function useLiveSession() {
  const peer = useRef<RTCPeerConnection | null>(null);
  const tracks = useRef<MediaStreamTrack[]>([]);
  const timer = useRef<number>(0);
  const [status, setStatus] = useState("");
  const [active, setActive] = useState(false);

  function cleanup() {
    const current = peer.current;
    peer.current = null;
    window.clearTimeout(timer.current);
    tracks.current.forEach(track => track.stop());
    tracks.current = [];
    current?.close();
  }

  function end(message = "Session ended.") {
    cleanup();
    setActive(false);
    setStatus(message);
  }

  useEffect(() => {
    window.addEventListener("pagehide", cleanup);
    return () => {
      window.removeEventListener("pagehide", cleanup);
      cleanup();
    };
  }, []);

  function start() {
    cleanup();
    const current = new RTCPeerConnection({ iceServers });
    peer.current = current;
    setActive(true);
    setStatus("Preparing session…");
    timer.current = window.setTimeout(() => end("Session expired."), sessionDuration);
    current.onconnectionstatechange = () => {
      if (peer.current !== current) return;
      switch (current.connectionState) {
        case "connected":
          setStatus("Connected.");
          break;
        case "failed":
        case "disconnected":
          end("Connection lost or blocked by the network. Start a new session.");
          break;
      }
    };
    return current;
  }

  function fail(error: unknown) {
    end(error instanceof Error ? error.message : "Could not start the session.");
  }

  return { peer, tracks, status, active, start, end, fail };
}

export function LiveFeedViewer() {
  const session = useLiveSession();
  const video = useRef<HTMLVideoElement>(null);
  const [link, setLink] = useState("");
  const [answer, setAnswer] = useState("");
  const [connecting, setConnecting] = useState(false);

  async function request() {
    setLink("");
    setAnswer("");
    setConnecting(false);
    let started: RTCPeerConnection | undefined;
    try {
      const peer = session.start();
      started = peer;
      const incoming = new MediaStream();
      peer.addTransceiver("video", { direction: "recvonly" });
      peer.addTransceiver("audio", { direction: "recvonly" });
      peer.ontrack = ({ track }) => {
        if (session.peer.current !== peer) return;
        incoming.addTrack(track);
        if (video.current) video.current.srcObject = incoming;
      };
      await peer.setLocalDescription(await peer.createOffer());
      const offer = await gather(peer);
      if (session.peer.current !== peer) return;
      const query = new URLSearchParams({ offer });
      setLink(new URL(`#/support/share?${query}`, window.location.href).href);
    } catch (error) {
      if (!started || session.peer.current === started) session.fail(error);
    }
  }

  async function connect() {
    const peer = session.peer.current;
    if (!peer) return;
    setConnecting(true);
    try {
      await peer.setRemoteDescription(description(answer.trim(), "answer"));
      setLink("");
      setAnswer("");
    } catch (error) {
      if (session.peer.current === peer) session.fail(error);
    } finally {
      setConnecting(false);
    }
  }

  return <section className="live-support" aria-label="Live camera and microphone">
    <h3>Live camera and microphone</h3>
    <p>Send the private request link to the person at the device. This does not contact the installed agent.</p>
    {!session.active && <button onClick={request}>Create live feed request</button>}
    {session.active && <button onClick={() => session.end()}>End session</button>}
    {session.active && link && <>
      <label>Private request link<textarea readOnly value={link} onFocus={event => event.currentTarget.select()} /></label>
      <label>Device user’s reply code<textarea value={answer} onChange={event => setAnswer(event.target.value)} maxLength={32_000} /></label>
      <button disabled={!answer.trim() || connecting} onClick={connect}>Connect live feed</button>
    </>}
    {session.active && <video ref={video} controls autoPlay playsInline aria-label="Approved live feed" />}
    <p role="status">{session.status}</p>
  </section>;
}

export function LiveFeedShare() {
  const [params] = useSearchParams();
  const offer = params.get("offer") ?? "";
  const session = useLiveSession();
  const [camera, setCamera] = useState(false);
  const [microphone, setMicrophone] = useState(false);
  const [reply, setReply] = useState("");
  const [sharedKinds, setSharedKinds] = useState<string[]>([]);

  async function approve() {
    setReply("");
    setSharedKinds([]);
    let peer: RTCPeerConnection | undefined;
    try {
      const request = description(offer, "offer");
      peer = session.start();
      await peer.setRemoteDescription(request);
      if (session.peer.current !== peer) return;
      const stream = await navigator.mediaDevices.getUserMedia({ video: camera, audio: microphone });
      if (session.peer.current !== peer) {
        stream.getTracks().forEach(track => track.stop());
        return;
      }
      session.tracks.current = stream.getTracks();
      for (const track of session.tracks.current) {
        peer.addTrack(track, stream);
        track.addEventListener("ended", () => stopFeed(track.kind));
      }
      setSharedKinds(session.tracks.current.map(track => track.kind));
      await peer.setLocalDescription(await peer.createAnswer());
      const code = await gather(peer);
      if (session.peer.current === peer) setReply(code);
    } catch (error) {
      if (!peer || session.peer.current === peer) session.fail(error);
    }
  }

  function stopFeed(kind: string) {
    session.tracks.current.find(track => track.kind === kind)?.stop();
    const remaining = session.tracks.current.filter(track => track.readyState === "live");
    setSharedKinds(remaining.map(track => track.kind));
    if (!remaining.length) session.end();
  }

  return <main className="live-support live-support-page">
    <h1>Live support request</h1>
    <p>Only approve if you received this link from a support person you know. Choose what to share and send your reply code only to that person. ESP does not record the feed.</p>
    {!session.active && <fieldset disabled={!offer}>
      <legend>Allow for this session only</legend>
      <label><input type="checkbox" checked={camera} onChange={event => setCamera(event.target.checked)} /> Camera</label>
      <label><input type="checkbox" checked={microphone} onChange={event => setMicrophone(event.target.checked)} /> Microphone</label>
      <button disabled={!camera && !microphone} onClick={approve}>Approve selected feeds</button>
    </fieldset>}
    {!offer && <p>No request link was provided.</p>}
    {session.active && <>
      <button onClick={() => session.end()}>Stop sharing and end session</button>
      {sharedKinds.map(kind => <button key={kind} onClick={() => stopFeed(kind)}>
        Stop {kind === "video" ? "camera" : "microphone"}
      </button>)}
      {sharedKinds.length > 0 && <p role="status">Enabled: {sharedKinds.map(kind => kind === "video" ? "camera" : "microphone").join(", ")}. Keep this tab open while sharing.</p>}
      {reply && <label>Private reply code<textarea readOnly value={reply} onFocus={event => event.currentTarget.select()} /></label>}
    </>}
    <p role="status">{session.status}</p>
  </main>;
}
