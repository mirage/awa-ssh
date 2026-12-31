(*
 * Copyright (c) 2017 Christiano F. Haesbaert <haesbaert@haesbaert.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *)

open Util

let src = Logs.Src.create "awa.channel" ~doc:"AWA channel"
module Log = (val Logs.src_log src : Logs.LOG)

(*
 * Channel entry
 *)

type state = Open | Sent_close
type stream = Stdout | Stderr

type channel_end = {
  id       : int;
  win      : int;
  max_pkt  : int;
}

type channel = {
  us    : channel_end;
  them  : channel_end;
  state : state;
  tosend: (stream * string) list;
}

let compare a b =
  Int.compare a.us.id b.us.id

type t = channel

module Ordered = struct
  type t = channel
  let compare = compare
end

let make_end id win max_pkt =
  let* () =
    guard (win >= 0 && win <= Ssh.max_win)
      (`Msg "window must be >= 0 & <= 2^32 - 1")
  in
  let* () =
    guard (max_pkt > 0 && max_pkt <= Ssh.max_win)
      (`Msg "max_pkt must be > 0 & <= 2^32 - 1")
  in
  Ok { id; win; max_pkt }

let make ~us ~them =
  { us; them; state = Open; tosend = [] }

let maybe_split off data =
  if off < String.length data then
    String.sub data 0 off, (String.length data - off)
  else
    data, 0

(* Refill our window once it drops below the threshold, meant to be called
   after decreasing our window internally. FIXME: currently, it is called
   as soon as we receive data. Eventually, this should be called only after
   the local process has consumed some amount; likely needs API changes. *)
let replenish t =
  if t.us.win < Ssh.channel_win_adj_threshold then
    let adjust = Ssh.channel_win_len - t.us.win in
    { t with us = { t.us with win = Ssh.channel_win_len } },
    Some (Ssh.Msg_channel_window_adjust (t.them.id, adjust))
  else
    t, None

let input_packet t data =
  let len = String.length data in
  let* () =
    guard (len <= t.us.max_pkt)
      (Printf.sprintf "received packet of %d bytes on channel %u, over the \
                       %d we advertised as our maximum size"
         len t.us.id t.us.max_pkt)
  in
  let* () =
    guard (len <= t.us.win)
      (Printf.sprintf "received packet of %d bytes on channel %u with only \
                       %d of window left"
         len t.us.id t.us.win)
  in
  let t, adjust = replenish { t with us = { t.us with win = t.us.win - len } } in
  Ok (t, data, adjust)

let pending t =
  let fn acc (_, data) = acc + String.length data in
  List.fold_left fn 0 t.tosend

let fragment ~stream t data =
  let msg off len =
    let sub = String.sub data off len in
    match stream with
    | Stdout -> Ssh.Msg_channel_data (t.them.id, sub)
    | Stderr -> Ssh.Msg_channel_extended_data (t.them.id, 1, sub) in
  let rec go acc off =
    let rem = String.length data - off in
    if rem > t.them.max_pkt
    then go (msg off t.them.max_pkt :: acc) (off + t.them.max_pkt)
    else List.rev (msg off rem :: acc) in
  go [] 0

let output_data ~flush ?(stream= Stdout) t data =
  let rec go win acc = function
    | (stream, data) :: rem when flush || win >= String.length data ->
      let win = max 0 (win - String.length data) in
      go win (fragment ~stream t data :: acc) rem
    | (stream, data) :: rem when win > 0 ->
      let left = String.length data - win in
      let tosend = (stream, String.sub data win left) :: rem in
      0, fragment ~stream t (String.sub data 0 win) :: acc, tosend
    | tosend -> win, acc, tosend in
  let tosend = match data with
    | "" -> t.tosend
    | data -> t.tosend @ [ stream, data ] in
  let win, frags, tosend = go t.them.win [] tosend in
  let t = { t with tosend; them = { t.them with win } } in
  Ok (t, List.concat (List.rev frags))

let flush t = output_data ~flush:true t ""

let adjust_window t len =
  let win = t.them.win + len in
  let* () = guard (win >= 0 && win <= Ssh.max_win) "window overflow" in
  output_data ~flush:false { t with them= { t.them with win } } ""

(*
 * Channel database
 *)

module Channel_map = Map.Make(Int)

type db = channel Channel_map.t

let empty_db = Channel_map.empty

let is_empty = Channel_map.is_empty

(* Find the next available free channel *)
let next_free db =
  let rec linear lkey = function
    | [] -> None
    | hd :: tl ->
      let key = fst hd in
      (* Find a hole *)
      if succ lkey <> key then
        Some (succ lkey)
      else
        linear key tl
  in
  match Channel_map.max_binding_opt db with
  | None -> Some 0
  | Some (key, _) ->
    (* If max binding is not max key *)
    if key <> (Ssh.max_channels - 1) then
      Some (succ key)
    else
      linear (-1) (Channel_map.bindings db)

let add ~id ~win ~max_pkt db =
  (* Find the next available free channel *)
  match next_free db with
  | None -> Error `No_channels_left
  | Some key ->
    let* them = make_end id win max_pkt in
    let* us = make_end key Ssh.channel_win_len Ssh.channel_max_pkt_len in
    let c = make ~us ~them in
    Ok (c, Channel_map.add key c db)

let update c db = Channel_map.add c.us.id c db

let remove id db = Channel_map.remove id db

let lookup id db = Channel_map.find_opt id db

let id c = c.us.id

let their_id c = c.them.id
