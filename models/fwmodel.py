"""The classifier network shared by training and export (needs PyTorch and
transformers: see requirements-train.txt)."""
import torch
from torch import nn
from transformers import AutoConfig, AutoModel

from fwdata import HEADS


class HeadedEncoder(nn.Module):
    """Encoder + mean pooling + one linear layer with a logit per head.

    forward(input_ids, attention_mask) -> logits [B, heads] in the order given. Mean
    pooling over the attention mask is used (not a CLS token) so the same code
    works for DeBERTa, ModernBERT and BERT-style encoders.
    """

    def __init__(self, encoder_name, dropout=0.1, pretrained=True, heads=HEADS):
        super().__init__()
        if pretrained:
            self.encoder = AutoModel.from_pretrained(encoder_name).float()
        else:
            self.encoder = AutoModel.from_config(AutoConfig.from_pretrained(encoder_name))
        hidden = self.encoder.config.hidden_size
        self.drop = nn.Dropout(dropout)
        self.out = nn.Linear(hidden, len(heads))

    def forward(self, input_ids, attention_mask):
        h = self.encoder(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
        m = attention_mask.unsqueeze(-1).to(h.dtype)
        pooled = (h * m).sum(1) / m.sum(1).clamp(min=1.0)
        return self.out(self.drop(pooled))


class WithSigmoid(nn.Module):
    """What gets exported: scores in [0, 1], the contract the Rust side expects."""

    def __init__(self, model):
        super().__init__()
        self.model = model

    def forward(self, input_ids, attention_mask):
        return torch.sigmoid(self.model(input_ids, attention_mask))
