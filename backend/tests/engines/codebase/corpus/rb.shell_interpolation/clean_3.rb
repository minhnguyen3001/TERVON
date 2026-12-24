# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def log(params)
    out, _st = Open3.capture2('git', 'log', params[:ref])
    out
  end
end
