import { Component } from '@angular/core';
import {WsService} from '../../services/ws.service';
import {FormsModule} from '@angular/forms';
import {NgForOf} from '@angular/common';

@Component({
  selector: 'app-chat',
  imports: [
    FormsModule,
    NgForOf
  ],
  templateUrl: './chat.html',
  styleUrl: './chat.css',
})
export class ChatComponent {
  name = 'Alice';
  host = 'ws://localhost:5000/ws/';
  messages: { from: string, text: string }[] = [];
  input = '';

  constructor(private ws: WsService) {
    ws.onMessage = (from, text) => {
      this.messages.push({ from, text });
    };
  }

  async connect() {
    await this.ws.connect(this.host, this.name);
  }

  async send() {
    if (!this.input) return;
    await this.ws.sendMessage(this.name, this.input);
    this.messages.push({ from: this.name, text: this.input });
    this.input = '';
  }
}
