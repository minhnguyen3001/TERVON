# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def fetch(params)
    Net::HTTP.start(params[:host], 443, use_ssl: true, min_version: :TLS1_2) { |h| h.get('/') }
  end
end
